"""GitHub REST oficial, descoberta pull-based e PRs de decisão."""

import base64
import json
import re
from http.client import IncompleteRead
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .contracts import DEDICATED, Invalid, digest, load, request
from .git_state import decision_path, path_for, request_prefix, validate_decision, verified_commit

BOT = "github-actions[bot]"
PUBLIC_MANAGER = "PedroMglo/PostgresSQL-Manager"
SHA = r"[0-9a-f]{64}"
MANAGED = r"<!-- postgres-request:v1 (" + SHA + r") ([a-f0-9]{40}) -->"
PARENT = r"<!-- postgres-project:v1 ([a-z][a-z0-9]{1,19}) -->"
APPROVAL_PR = r"<!-- postgres-decision:v1 (" + SHA + r") -->"


class GitHubError(RuntimeError):
    """Erro externo sem corpo de resposta ou credenciais."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class GitHub:
    def __init__(self, token, *, consumer_token=None, public_approval_token=None):
        if not token:
            raise GitHubError("Credencial GitHub em falta")
        self.token = token
        self.consumer_reader = GitHub(consumer_token) if consumer_token else None
        self.public_approval_token = public_approval_token

    def send(self, method, path, body=None, *, api_version="2022-11-28"):
        if not re.fullmatch(r"[a-zA-Z0-9_?=./%&+,-]+", path) or ".." in path.split("/"):
            raise Invalid("Caminho GitHub inválido")
        public_root = f"repos/{PUBLIC_MANAGER}"
        public_read = method == "GET" and (
            path == public_root or path.startswith(public_root + "/")
        )
        token = (
            self.public_approval_token if public_read and self.public_approval_token else self.token
        )
        req = Request(
            "https://api.github.com/" + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": "Bearer " + token,
                "X-GitHub-Api-Version": api_version,
                "Content-Type": "application/json",
            },
            method=method,
        )
        attempts = 3 if method == "GET" else 1
        for attempt in range(attempts):
            try:
                with build_opener(NoRedirect()).open(req, timeout=30) as reply:
                    raw = reply.read(12_000_001)
                    if len(raw) > 12_000_000:
                        raise GitHubError("Resposta GitHub excede o limite")
                    length = reply.headers.get("Content-Length", "")
                    if length.isdecimal() and len(raw) != int(length):
                        raise IncompleteRead(b"")
                    return json.loads(raw) if raw else None
            except HTTPError as error:
                if public_read:
                    raise GitHubError(
                        f"GitHub recusou leitura do Manager público (HTTP {error.code})"
                    ) from None
                raise GitHubError(f"GitHub respondeu HTTP {error.code}") from None
            except (
                ConnectionError,
                IncompleteRead,
                TimeoutError,
                URLError,
                UnicodeDecodeError,
                json.JSONDecodeError,
            ):
                if attempt + 1 == attempts:
                    raise GitHubError("Falhou a leitura da resposta do GitHub") from None
                sleep(attempt + 1)

    def get(self, path):
        return self.send("GET", path)

    def pages(self, path):
        connector = "&" if "?" in path else "?"
        for page in range(1, 101):
            rows = self.get(f"{path}{connector}per_page=100&page={page}")
            yield from rows
            if len(rows) < 100:
                return
        raise GitHubError("Paginação excedeu limite; intervenção necessária")

    def permission(self, repo, actor):
        return self.get(f"repos/{repo}/collaborators/{actor}/permission")["permission"]

    def graphql(self, query, **variables):
        result = self.send("POST", "graphql", {"query": query, "variables": variables})
        if result.get("errors"):
            raise GitHubError("GitHub GraphQL recusou a operação")
        return result["data"]


def main_protection(api, repo, snapshot):
    root = f"repos/{repo}"
    branch = api.get(root + "/branches/main")
    if not branch["protected"] or branch["commit"]["sha"] != snapshot:
        raise GitHubError("Main tem de estar protegida e coincidir com a revisão em execução")
    rules = api.get(root + "/rules/branches/main")
    reviews = [r for r in rules if r["type"] == "pull_request"]
    checks = {
        check["context"]
        for rule in rules
        if rule["type"] == "required_status_checks"
        for check in rule["parameters"]["required_status_checks"]
        if rule["parameters"].get("strict_required_status_checks_policy")
        and check.get("integration_id") == 15368
    }
    if (
        not any(
            r["parameters"].get("required_approving_review_count", 0) >= 1
            and r["parameters"].get("dismiss_stale_reviews_on_push")
            and r["parameters"].get("require_code_owner_review")
            for r in reviews
        )
        or not {"quality", "approval", "secrets"} <= checks
        or not {"deletion", "non_fast_forward", "required_signatures"} <= {r["type"] for r in rules}
    ):
        raise GitHubError(
            "Ruleset de main sem revisão, checks vinculados, assinaturas ou proteção do histórico"
        )
    if not verified_commit(api, repo, snapshot):
        raise GitHubError("A revisão em execução exige assinatura verificada")


def consumer_reader(api, policy, repository):
    authority = policy["repository"]
    if repository == authority:
        return api
    reader = api.consumer_reader or api
    source_visibility = reader.get(f"repos/{repository}").get("visibility")
    if (
        source_visibility != "public"
        and api.get(f"repos/{authority}").get("visibility") != "private"
    ):
        raise Invalid("Pedidos de consumidores privados requerem autoridade GitHub privada")
    return reader


def require_private_catalog_authority(api, policy):
    scoped = any("catalog_scope" in origin for origin in policy["projects"].values())
    if scoped and (
        policy.get("environment") not in {"dev", "prd"}
        or api.get(f"repos/{policy['repository']}").get("visibility") != "private"
    ):
        raise Invalid("Âmbito de catálogo exige autoridade privada e ambiente explícito")


def remote_request(api, source, *, policy=None):
    value = request(remote_json(api, source), policy=policy)
    if source["path"] != path_for(value, policy):
        raise Invalid("Origem e identidade divergem")
    return value


def remote_json(api, source):
    content = api.get(
        f"repos/{source['repository']}/contents/{source['path']}?ref={source['commit']}"
    )
    if (
        content.get("type") != "file"
        or content.get("encoding") != "base64"
        or content["size"] > 65536
    ):
        raise Invalid("Origem tem de ser um ficheiro JSON regular e limitado")
    return load(base64.b64decode(content["content"]))


def tracking_tip(reader, origin):
    ref = quote(origin["branch"], safe="")
    return reader.get(f"repos/{origin['repository']}/branches/{ref}")["commit"]["sha"]


def require_ancestor(reader, repo, commit, tip):
    if commit != tip:
        comparison = reader.get(f"repos/{repo}/compare/{commit}...{tip}")
        if comparison["merge_base_commit"]["sha"] != commit:
            raise Invalid("Commit do pedido fora da branch registada")


def selected_airflow_revision(api, policy, reader, origin, tip, snapshots):
    entry = origin["airflow_deployment"]
    target = {"dev": "development", "prd": "production"}.get(policy.get("environment"))
    if target is None:
        raise Invalid("Integração Airflow exige ambiente PostgreSQL explícito")
    manager = entry["repository"]
    airflow = consumer_reader(api, policy, manager)
    if manager not in snapshots:
        main = airflow.get(f"repos/{manager}/branches/main")
        revision = main["commit"]["sha"]
        if not main["protected"] or not verified_commit(airflow, manager, revision):
            raise Invalid("O manifesto Airflow exige main protegida e assinada")
        snapshots[manager] = revision
    manifest = remote_json(
        airflow,
        {
            "repository": manager,
            "commit": snapshots[manager],
            "path": f"projects/{policy['environment']}/{entry['project']}.json",
        },
    )
    expected = {
        "contract_version": 1,
        "project_id": entry["project"],
        "repository": origin["repository"],
        "branch": origin["branch"],
        "environment": target,
        "bundle_path": "airflow",
    }
    if (
        not isinstance(manifest, dict)
        or manifest.keys() != expected.keys() | {"commit_sha", "enabled"}
        or any(manifest[key] != value for key, value in expected.items())
        or type(manifest["enabled"]) is not bool
        or not isinstance(manifest["commit_sha"], str)
        or not re.fullmatch(r"[0-9a-f]{40}", manifest["commit_sha"])
    ):
        raise Invalid("Manifesto Airflow fora do consumidor ou ambiente registado")
    if not manifest["enabled"]:
        return None
    require_ancestor(reader, origin["repository"], manifest["commit_sha"], tip)
    return manifest["commit_sha"]


def validate_origin(api, value, policy, *, check_branch=True):
    validate_decision(value, policy)
    if "catalog_scope" in policy["projects"][value["request"]["project"]]:
        require_private_catalog_authority(api, policy)
    source = value["source"]
    reader = consumer_reader(api, policy, source["repository"])
    if check_branch:
        origin = policy["projects"][value["request"]["project"]]
        tip = tracking_tip(reader, origin)
        require_ancestor(reader, source["repository"], source["commit"], tip)
        if "airflow_deployment" in origin and value["action"] == "approve":
            pinned = selected_airflow_revision(api, policy, reader, origin, tip, {})
            if (
                value["request"]["kind"] in DEDICATED
                or not pinned
                or remote_request(reader, source | {"commit": pinned}, policy=policy)
                != value["request"]
            ):
                raise Invalid("Pedido fora do manifesto Airflow selecionado")
    if remote_request(reader, source, policy=policy) != value["request"]:
        raise Invalid("Pedido imutável diverge da decisão")


def discover_project(api, policy, project, origin, snapshots):
    repo = origin["repository"]
    reader = consumer_reader(api, policy, repo)
    commit = tracking_tip(reader, origin)
    if "airflow_deployment" in origin:
        commit = selected_airflow_revision(api, policy, reader, origin, commit, snapshots)
        if commit is None:
            return {}
    tree = reader.get(f"repos/{repo}/git/trees/{commit}?recursive=1")
    if tree["truncated"]:
        raise GitHubError("Árvore Git truncada")
    prefix = request_prefix(policy, project)
    found = {}
    for entry in tree["tree"]:
        path = entry["path"]
        if not (path.startswith(prefix) and path.endswith(".json")):
            continue
        if entry["mode"] != "100644" or "/" in path.removeprefix(prefix):
            raise Invalid("Pedido tem de ser um ficheiro regular no diretório canónico")
        source = {"repository": repo, "commit": commit, "path": path}
        value = remote_request(reader, source, policy=policy)
        if "airflow_deployment" in origin and value["kind"] in DEDICATED:
            raise Invalid("Operação administrativa não pode vir de um deploy Airflow")
        found[digest(value)] = (value, source)
    return found


def discover(api, policy, *, project_errors=None):
    require_private_catalog_authority(api, policy)
    found = {}
    snapshots = {}
    for project, origin in sorted(policy["projects"].items()):
        try:
            found.update(discover_project(api, policy, project, origin, snapshots))
        except Invalid as error:
            if project_errors is None:
                raise
            project_errors[project] = str(error)
    return found


def marker(issue, pattern):
    lines = (issue.get("body") or "").splitlines()
    if "pull_request" in issue or issue["user"]["login"] != BOT or not lines:
        return None
    return re.fullmatch(pattern, lines[0])


def issue_body(sha, request_value, source):
    stable = f"<!-- postgres-request:v1 {sha} {source['commit']} -->"
    path = source["path"]
    origin = f"https://github.com/{source['repository']}/blob/{source['commit']}/{path}"
    return (
        f"{stable}\n"
        f"Pedido PostgreSQL v1 de `{request_value['project']}`.\n\n"
        f"- Origem imutável [`{path}`]({origin})\n"
        f"- SHA-256 `{sha}`\n"
        f"- Dependências `{', '.join(request_value['depends_on']) or 'nenhuma'}`\n\n"
        f"```json\n{json.dumps(request_value, indent=2, sort_keys=True)}\n```\n\n"
        "Um administrador pode pedir o PR com `/approve SHA-256`, "
        "`/reject SHA-256` ou `/revoke SHA-256`. O merge protegido e as provas "
        "PostgreSQL determinam o estado do pedido.\n"
    )


def apply_labels(api, root, issue, title):
    name = "pg-state:" + title
    labels = [r["name"] for r in issue["labels"]]
    desired = [r for r in labels if not r.startswith("pg-state:")] + [name]
    if sorted(labels) == sorted(desired):
        return issue
    existing = {label["name"] for label in api.pages(root + "/labels")}
    if name not in existing:
        api.send(
            "POST",
            root + "/labels",
            {"name": name, "color": "216b39" if title == "VERIFIED" else "8250df"},
        )
    return api.send("PATCH", f"{root}/issues/{issue['number']}", {"labels": desired})


def ensure_relation(api, issue_path, relation, related, relation_id):
    existing = {i["id"] for i in api.pages(f"{issue_path}/{relation}")}
    if related["id"] not in existing:
        api.send("POST", f"{issue_path}/{relation}", {relation_id: related["id"]})


def publish(api, policy, found):
    root = f"repos/{policy['repository']}"
    if any(value["kind"] in DEDICATED for value, _ in found.values()):
        if api.get(root).get("visibility") != "private":
            raise Invalid("Pedidos de release e adoção requerem autoridade GitHub privada")
    all_issues = list(api.pages(root + "/issues?state=all"))
    known = {}
    parents = {}
    for issue in all_issues:
        match = marker(issue, MANAGED)
        if match:
            sha = match[1]
            if sha in known:
                raise Invalid("Dois issues canónicos para o mesmo pedido")
            known[sha] = issue
        match = marker(issue, PARENT)
        if match:
            parents[match[1]] = issue
    for sha, (value, source) in found.items():
        project = value["project"]
        if project not in parents:
            parents[project] = api.send(
                "POST",
                root + "/issues",
                {
                    "title": f"Operações PostgreSQL / {project}",
                    "body": f"<!-- postgres-project:v1 {project} -->\nPedidos PostgreSQL deste consumidor.",
                },
            )
        if sha not in known:
            issue = api.send(
                "POST",
                root + "/issues",
                {
                    "title": f"[{value['kind']}] {project} / {value['id']} / {sha[:12]}",
                    "body": issue_body(sha, value, source),
                },
            )
            known[sha] = apply_labels(api, root, issue, "AWAITING_APPROVAL")
        parent = parents[project]
        ensure_relation(
            api, f"{root}/issues/{parent['number']}", "sub_issues", known[sha], "sub_issue_id"
        )
    for sha, (value, _) in found.items():
        for dep in value["depends_on"]:
            if dep in known and dep in found and found[dep][0]["project"] == value["project"]:
                ensure_relation(
                    api,
                    f"{root}/issues/{known[sha]['number']}",
                    "dependencies/blocked_by",
                    known[dep],
                    "issue_id",
                )
    return known


def assert_ticket(issue, value):
    match = marker(issue, MANAGED)
    if not match or match[1] != value["request_sha256"] or match[2] != value["source"]["commit"]:
        raise Invalid("Decisão não pertence ao issue canónico")
    if issue["body"] != issue_body(value["request_sha256"], value["request"], value["source"]):
        raise Invalid("Apresentação do pedido foi alterada")


def trusted_command(api, repo, policy, issue, sha):
    comments = list(api.pages(f"repos/{repo}/issues/{issue['number']}/comments"))
    for comment in reversed(comments):
        match = re.fullmatch(r"/(approve|reject|revoke) (" + SHA + r")", comment["body"].strip())
        actor = comment["user"]["login"]
        if (
            match
            and match[2] == sha
            and comment["user"]["type"] == "User"
            and comment["created_at"] == comment["updated_at"]
            and actor in policy["administrators"]
            and api.permission(repo, actor) == "admin"
        ):
            return match[1]
    return None


def proposal(api, policy, issue_number, found, decisions):
    repo = policy["repository"]
    issue = api.get(f"repos/{repo}/issues/{issue_number}")
    match = marker(issue, MANAGED)
    if not match:
        raise Invalid("Issue sem pedido canónico")
    sha, commit = match.groups()
    action = trusted_command(api, repo, policy, issue, sha)
    if action is None:
        return None
    previous = decisions.get(f"decisions/{sha}.approve.json")
    if f"decisions/{sha}.{action}.json" in decisions:
        return None
    if previous:
        if action != "revoke":
            return None
        value = previous | {"action": action}
    else:
        if action == "revoke" or f"decisions/{sha}.reject.json" in decisions or sha not in found:
            return None
        request_value, source = found[sha]
        value = {
            "version": 1,
            "action": action,
            "request_sha256": sha,
            "issue": issue_number,
            "source": source | {"commit": commit},
            "request": request_value,
        }
    assert_ticket(issue, value)
    validate_origin(api, value, policy)
    return value


def create_decision_pr(api, writer, policy, value, snapshot):
    repo = policy["repository"]
    root = f"repos/{repo}"
    sha, action = value["request_sha256"], value["action"]
    branch = f"automation/pg-{action}-{sha}"
    head = f"{repo.split('/')[0]}:{branch}"
    if list(api.pages(f"{root}/pulls?state=open&head={quote(head, safe='')}")):
        return
    ref = next(
        (
            r
            for r in api.pages(f"{root}/git/matching-refs/heads/{branch}")
            if r["ref"] == f"refs/heads/{branch}"
        ),
        None,
    )
    if ref is None:
        writer.send("POST", root + "/git/refs", {"ref": f"refs/heads/{branch}", "sha": snapshot})
    path = decision_path(value)
    content = base64.b64encode(
        (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    ).decode()
    if ref is None or ref["object"]["sha"] == snapshot:
        response = writer.graphql(
            """mutation($input: CreateCommitOnBranchInput!) {
                createCommitOnBranch(input: $input) {
                    commit { oid signature { isValid state } }
                }
            }""",
            input={
                "branch": {"repositoryNameWithOwner": repo, "branchName": branch},
                "expectedHeadOid": snapshot,
                "message": {"headline": f"Decisão PostgreSQL {action} {sha[:12]}"},
                "fileChanges": {"additions": [{"path": path, "contents": content}]},
            },
        )
        created = response["createCommitOnBranch"]["commit"]
        signature = created.get("signature") or {}
        if signature.get("isValid") is not True or signature.get("state") != "VALID":
            raise GitHubError("A revisão automatizada exige assinatura verificada")
    else:
        existing_sha = ref["object"]["sha"]
        existing = api.get(f"{root}/contents/{path}?ref={existing_sha}")
        if load(base64.b64decode(existing["content"])) != value:
            raise Invalid("Branch de decisão já existe com outro conteúdo")
        if not verified_commit(api, repo, existing_sha):
            raise GitHubError("A revisão existente da decisão exige assinatura verificada")
    writer.send(
        "POST",
        root + "/pulls",
        {
            "head": branch,
            "base": "main",
            "title": f"PostgreSQL: {action} {sha[:12]}",
            "body": f"<!-- postgres-decision:v1 {sha} -->\nPedido #{value['issue']}. Revisão administrativa obrigatória.",
        },
    )


def report(api, policy, grant, state, envelope=None, *, receipt_first=False):
    root = f"repos/{policy['repository']}"
    path = f"{root}/issues/{grant['issue']}"
    issue = api.get(path)
    assert_ticket(issue, grant)
    status = state["status"]
    if receipt_first:
        labels = {row["name"] for row in issue["labels"] if row["name"].startswith("pg-state:")}
        if (
            status != "VERIFIED"
            or not envelope
            or issue["state"] != "open"
            or labels != {"pg-state:AWAITING_APPROVAL"}
        ):
            raise Invalid("Relatório de recuperação exige pedido em espera e recibo verificado")
    else:
        state_label = apply_labels(api, root, issue, status)
    stable = f"<!-- postgres-status:v1 {grant['request_sha256']} -->"
    lines = [stable, f"Estado `{status}` · PRE `{state['pre']}` · POST `{state['post']}`."]
    if status == "REVOKED" and (withdrawal := grant.get("withdrawal_proof")):
        lines.extend(
            [
                "",
                f"Retirada aprovada em `PedroMglo/PostgresSQL-Manager#{withdrawal['withdrawal_pr']}` "
                f"na revisão `{withdrawal['withdrawal_commit']}`.",
            ]
        )
    if envelope:
        lines.extend(
            [
                "",
                f"SHA-256 do recibo `{digest(envelope)}`",
                "",
                "```json",
                json.dumps(envelope, indent=2, sort_keys=True),
                "```",
            ]
        )
    body = "\n".join(lines)
    existing = next(
        (
            c
            for c in api.pages(path + "/comments")
            if c["user"]["login"] == BOT and c["body"].splitlines()[:1] == [stable]
        ),
        None,
    )
    if not existing:
        api.send("POST", path + "/comments", {"body": body})
    elif existing["body"] != body:
        if receipt_first:
            raise Invalid("Pedido já contém outro relatório canónico")
        api.send("PATCH", f"{root}/issues/comments/{existing['id']}", {"body": body})
    if receipt_first:
        state_label = apply_labels(api, root, issue, status)
    if (
        status == "VERIFIED"
        and envelope
        and (state_label["state"] != "closed" or state_label.get("state_reason") != "completed")
    ):
        api.send("PATCH", path, {"state": "closed", "state_reason": "completed"})
    elif status != "VERIFIED" and state_label["state"] == "closed":
        api.send("PATCH", path, {"state": "open"})
