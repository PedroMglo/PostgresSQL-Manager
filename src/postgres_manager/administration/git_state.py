"""Leitura de objetos Git imutáveis e decisão administrativa por PR."""

import os
import re
import subprocess
from pathlib import Path

from .contracts import ROOT, Invalid, digest, load, plan, read, request, validate

AUTHORITY_FILES = {
    **{
        f".github/workflows/{name}.yml": f".github/workflows/{name}.yml"
        for name in (
            "approval",
            "ci",
            "maintenance",
            "projects",
            "reconcile",
            "requests",
            "security",
        )
    },
    ".github/actions/manager-code/action.yml": ".github/actions/manager-code/action.yml",
    ".github/workflows/approved-operation.yml": "templates/approved-operation.workflow.yml",
}


def authority_root():
    configured = os.environ.get("PGMANAGER_AUTHORITY_ROOT")
    return Path(configured).resolve(strict=True) if configured else ROOT


def git(*args):
    return subprocess.check_output(["git", "-C", str(authority_root()), *args], timeout=30)


def revision():
    return git("rev-parse", "HEAD").decode().strip()


def local_files(directory):
    root = authority_root() / directory
    if root.is_symlink():
        raise Invalid(f"O diretório da autoridade exige um caminho regular em {directory}")
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob("*") if p.is_file() or p.is_symlink())


def authority():
    root = authority_root()
    path = root / "policies/authority.json"
    if path.resolve() != path:
        raise Invalid("A autoridade exige policies/authority.json sem ligações simbólicas")
    policy = read(path)
    validate(policy, "policy")
    for project_id in policy["projects"]:
        request_prefix(policy, project_id)
    return policy


def authority_file(root, relative, limit):
    path = root / relative
    if not path.is_file() or path.resolve() != path:
        raise Invalid(f"A autoridade exige um ficheiro regular em {relative}")
    with path.open("rb") as stream:
        return stream.read(limit + 1)


def verify_authority_layout(policy):
    workspace = authority_root()
    if workspace == ROOT:
        return
    if policy.get("environment") not in {"dev", "prd"}:
        raise Invalid("A autoridade separada exige um ambiente explícito")

    code = ["git", "-C", str(ROOT)]
    pin = subprocess.check_output([*code, "rev-parse", "HEAD"], timeout=10).strip()
    if not re.fullmatch(rb"[0-9a-f]{40}", pin) or (
        authority_file(workspace, "policies/manager-code.sha", 41) != pin + b"\n"
    ):
        raise Invalid("A autoridade exige o checkout do Manager no SHA fixado")
    for destination, source in AUTHORITY_FILES.items():
        expected = subprocess.check_output([*code, "show", f"{pin.decode()}:{source}"], timeout=10)
        if authority_file(workspace, destination, len(expected)) != expected:
            raise Invalid(
                f"O workflow da autoridade diverge da revisão do Manager em {destination}"
            )
    codeowners = authority_file(workspace, ".github/CODEOWNERS", 32768)
    if len(codeowners) > 32768 or not codeowners.strip():
        raise Invalid("A autoridade exige CODEOWNERS")


def request_prefix(policy, project_id):
    if (
        policy is None
        or policy.get("projects", {}).get(project_id, {}).get("request_layout") != "environment"
    ):
        return f"requests/{project_id}/"
    environment = policy.get("environment")
    if environment not in {"dev", "prd"}:
        raise Invalid("Origem por ambiente exige ambiente explícito na autoridade")
    return f"requests/{environment}/{project_id}/"


def path_for(item, policy=None):
    return f"{request_prefix(policy, item['project'])}{item['id']}.json"


def decision_path(value):
    action = value["action"]
    return f"decisions/{value['request_sha256']}.{action}.json"


def validate_decision(value, policy):
    validate(value, "decision")
    item = request(value["request"], policy=policy)
    project = policy["projects"].get(item["project"])
    if (
        not project
        or value["source"]["repository"] != project["repository"]
        or value["source"]["path"] != path_for(item, policy)
        or digest(item) != value["request_sha256"]
    ):
        raise Invalid("Decisão fora da autoridade ou do hash da origem")
    if value["action"] == "revoke" and value["request"]["operation"] != "grant":
        raise Invalid("A revogação v1 é reservada a pedidos DCL")
    if value["action"] == "adopt" and item["kind"] not in (
        "database",
        "schema",
        "role",
        "table",
        "index",
        "extension",
    ):
        raise Invalid("Adoção v1 exige identidade durável com OID")
    return value


def load_tree(policy):
    items = {}
    for path in local_files("requests"):
        if path.name == ".gitkeep":
            continue
        rel = path.relative_to(authority_root()).as_posix()
        value = request(read(path), policy=policy)
        project = policy["projects"].get(value["project"])
        if (
            rel != path_for(value, policy)
            or not project
            or {k: v for k, v in project.items() if k not in {"catalog_scope", "request_layout"}}
            != {"repository": policy["repository"], "branch": "main"}
        ):
            raise Invalid("Origem local do pedido não registada")
        items[digest(value)] = value
    decisions = {}
    for path in local_files("decisions"):
        if path.name == ".gitkeep":
            continue
        value = validate_decision(read(path), policy)
        rel = path.relative_to(authority_root()).as_posix()
        if rel != decision_path(value):
            raise Invalid("Caminho de decisão incompatível")
        decisions[rel] = value
    verify_decision_graph(decisions, policy=policy)
    return items, decisions


def verify_decision_graph(decisions, *, policy=None):
    approvals = {i["request_sha256"]: i for i in decisions.values() if i["action"] == "approve"}
    issues = [i["issue"] for i in approvals.values()]
    if len(issues) != len(set(issues)):
        raise Invalid("Issue associado a múltiplos pedidos")
    for record in decisions.values():
        sha = record["request_sha256"]
        if record["action"] == "revoke":
            approval = approvals.get(sha)
            if approval is None or record | {"action": "approve"} != approval:
                raise Invalid("Revogação não referencia exatamente a aprovação")
        if record["action"] == "adopt":
            expected = {key: value for key, value in record.items() if key != "adoption_sha256"}
            if approvals.get(sha) != expected | {"action": "approve"}:
                raise Invalid("Adoção não referencia exatamente a aprovação")
        if record["action"] == "reject" and sha in approvals:
            raise Invalid("Pedido rejeitado e aprovado simultaneamente")
    plan({sha: i["request"] for sha, i in approvals.items()}, policy=policy)


def immutable_changes(base, head):
    changed = git("diff", "--name-status", "--no-renames", base, head, "--", "decisions/").decode()
    for entry in changed.splitlines():
        status, path = entry.split("\t", 1)
        if status != "A" or not re.fullmatch(
            r"decisions/[0-9a-f]{64}\.(approve|reject|revoke|adopt)\.json", path
        ):
            raise Invalid("O registo de decisões só admite adições")
    return [entry.split("\t", 1)[1] for entry in changed.splitlines()]


def verified_commit(api, repo, sha):
    commit = api.get(f"repos/{repo}/commits/{sha}")
    verdict = commit.get("commit", {}).get("verification") or {}
    return (
        commit.get("sha") == sha
        and verdict.get("verified") is True
        and verdict.get("reason") == "valid"
    )


def protected_review(api, repo, pull):
    head = pull["head"]["sha"]
    merged = pull["merged_at"]
    endpoint = f"repos/{repo}/commits/{head}/statuses"
    statuses = [
        status
        for status in api.pages(endpoint)
        if status["context"] == "approval" and status["created_at"] <= merged
    ]
    if not statuses:
        return False
    last = max(statuses, key=lambda status: (status["created_at"], status["id"]))
    run_url = re.fullmatch(
        rf"https://github\.com/{re.escape(repo)}/actions/runs/([0-9]+)",
        last.get("target_url") or "",
    )
    if (
        last["state"] != "success"
        or last["creator"]["login"] != "github-actions[bot]"
        or not run_url
    ):
        return False
    run = api.get(f"repos/{repo}/actions/runs/{run_url[1]}")
    if (
        run["path"] != ".github/workflows/approval.yml"
        or run["conclusion"] != "success"
        or run["created_at"] > last["created_at"]
    ):
        return False
    if run["event"] != "pull_request_target" and (
        run["event"] not in {"workflow_run", "workflow_dispatch"}
        or run.get("head_branch") != "main"
        or (run.get("head_repository") or {}).get("full_name") != repo
        or not re.fullmatch(r"[0-9a-f]{40}", run.get("head_sha") or "")
        or not verified_commit(api, repo, run["head_sha"])
    ):
        return False
    path = f"repos/{repo}/pulls/{pull['number']}/reviews"
    latest = {}
    author = pull["user"]["login"]
    for review in api.pages(path):
        actor = review["user"]["login"]
        if (
            actor != author
            and review.get("submitted_at", "") <= merged
            and review["state"] != "COMMENTED"
        ):
            latest[actor] = review
    return any(
        review["state"] == "APPROVED" and review["commit_id"] == head for review in latest.values()
    )


def prove_merge(api, path, value, policy, snapshot):
    repo = policy["repository"]
    raw = load(git("show", f"{snapshot}:{path}"))
    if raw != value:
        raise Invalid("Decisão local diverge de Git")
    commit = (
        git("log", "--first-parent", "-1", "--format=%H", snapshot, "--", path).decode().strip()
    )
    if not commit:
        raise Invalid("Decisão sem commit")
    parents = git("show", "-s", "--format=%P", commit).decode().split()
    if not parents or path not in immutable_changes(parents[0], commit):
        raise Invalid("Decisão não foi introduzida no merge verificado")
    if not verified_commit(api, repo, commit):
        raise Invalid("Merge administrativo exige assinatura verificada")
    for summary in api.pages(f"repos/{repo}/commits/{commit}/pulls"):
        number = summary["number"]
        pull = api.get(f"repos/{repo}/pulls/{number}")
        actor = (pull.get("merged_by") or {}).get("login")
        if (
            pull.get("merged")
            and pull.get("merge_commit_sha") == commit
            and pull["base"]["ref"] == "main"
            and pull["base"]["repo"]["full_name"] == repo
            and actor in policy["administrators"]
            and api.permission(repo, actor) == "admin"
            and verified_commit(api, repo, pull["head"]["sha"])
            and protected_review(api, repo, pull)
        ):
            return value | {"merge_commit": commit, "pr": number}
    raise Invalid("Decisão sem merge autenticado de um administrador em main")
