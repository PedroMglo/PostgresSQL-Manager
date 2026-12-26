"""Entradas administrativas determinísticas do PostgreSQL Manager."""

import argparse
import base64
import json
import os
import re
import subprocess
import sys

import psycopg

from .contracts import DEDICATED, Invalid, canonical, load, read
from .git_state import (
    authority,
    authority_root,
    immutable_changes,
    load_tree,
    prove_merge,
    revision,
    verified_commit,
    verify_authority_layout,
    verify_decision_graph,
)
from .github import (
    GitHub,
    GitHubError,
    assert_ticket,
    create_decision_pr,
    discover,
    main_protection,
    proposal,
    publish,
    report,
    require_private_catalog_authority,
    validate_origin,
)
from .postgres import Blocked
from .projects import sync_projects
from .receipts import verify, verify_connect_receipt
from .reconcile import reconcile_and_report, reconciliation_failed


def api_client():
    public_token = None
    name = "PGMANAGER_PUBLIC_APPROVAL_TOKEN_FILE"
    if name in os.environ:
        from postgres_manager.operations.authority import private_input

        with private_input(name).open("rb") as stream:
            raw = stream.read(1025)
        credential = raw.strip()
        if len(raw) > 1024 or not re.fullmatch(rb"[!-~]+", credential):
            raise Blocked("Credencial de leitura do Manager público inválida")
        public_token = credential.decode("ascii")
    return GitHub(
        os.environ.get("GH_TOKEN"),
        consumer_token=os.environ.get("CONSUMER_READ_TOKEN"),
        public_approval_token=public_token,
    )


def check_pull(api, policy, number, expected_head):
    from .sealed_approvals import DIRECTORY, MANAGER, check_public_pull

    repo = policy["repository"]
    pull = api.get(f"repos/{repo}/pulls/{number}")
    if pull["base"]["ref"] != "main" or pull["head"]["sha"] != expected_head:
        raise Invalid("Base ou revisão do PR mudou")
    paths = list(api.pages(f"repos/{repo}/pulls/{number}/files"))
    if len(paths) != pull["changed_files"]:
        raise Invalid("Não foi possível verificar todos os ficheiros do PR")
    decisions = [
        f
        for f in paths
        if f["filename"].startswith("decisions/")
        or f.get("previous_filename", "").startswith("decisions/")
    ]
    sealed = [
        f
        for f in paths
        if f["filename"].startswith(DIRECTORY)
        or f.get("previous_filename", "").startswith(DIRECTORY)
    ]
    if sealed:
        if (
            repo != MANAGER
            or len(paths) != len(sealed)
            or pull["head"]["repo"]["full_name"] != repo
            or not verified_commit(api, repo, expected_head)
        ):
            raise Invalid("A aprovação opaca exige um PR assinado dedicado na autoridade pública")
        snapshot = revision()
        main_protection(api, repo, snapshot)
        check_public_pull(api, snapshot, expected_head, sealed)
        current = api.get(f"repos/{repo}/pulls/{number}")
        if current["head"]["sha"] != expected_head or current["base"]["ref"] != "main":
            raise Invalid("PR de aprovações opacas mudou durante a validação")
        return
    if not decisions:
        return
    if not verified_commit(api, repo, expected_head):
        raise Invalid("A revisão da decisão exige assinatura verificada")
    if len(paths) != len(decisions) or len(decisions) > 40:
        raise Invalid("PR de decisão deve conter somente adições ao registo")
    main_protection(api, repo, revision())
    _, base = load_tree(policy)
    origin = pull["head"]["repo"]["full_name"]
    if origin != repo:
        raise Invalid("PR de decisão deve originar no repositório administrativo")
    files = validate_candidate(api, policy, number, pull["head"]["sha"], decisions, base)
    verify_decision_graph(base | files, policy=policy)
    current = api.get(f"repos/{repo}/pulls/{number}")
    if current["head"]["sha"] != expected_head or current["base"]["ref"] != "main":
        raise Invalid("PR mudou durante a validação")


def validate_candidate(api, policy, number, head, changes, base):
    repo = policy["repository"]
    files = {}
    for entry in changes:
        path = entry["filename"]
        if (
            entry["status"] != "added"
            or path in base
            or not re.fullmatch(
                r"decisions/[0-9a-f]{64}\.(approve|reject|revoke|adopt)\.json", path
            )
        ):
            raise Invalid("Decisões são append-only")
        blob = api.get(f"repos/{repo}/contents/{path}?ref={head}")
        if blob.get("type") != "file" or blob.get("encoding") != "base64" or blob["size"] > 65536:
            raise Invalid("A decisão deve ser ficheiro JSON regular")
        value = load(base64.b64decode(blob["content"]))
        validate_origin(api, value, policy)
        from .git_state import decision_path

        if decision_path(value) != path:
            raise Invalid(f"Caminho da decisão inválido no PR {number}")
        issue = api.get(f"repos/{repo}/issues/{value['issue']}")
        assert_ticket(issue, value)
        files[path] = value
    return files


def print_changes(value):
    print(json.dumps(value, sort_keys=True))


def requests(api, policy, snapshot, issue):
    _, decisions = load_tree(policy)
    if api.get(f"repos/{policy['repository']}/branches/main")["commit"]["sha"] != snapshot:
        raise Invalid("Revisão administrativa desatualizada")
    project_errors = {}
    found = discover(api, policy, project_errors=project_errors)
    known = publish(api, policy, found)
    writer_token = os.environ.get("DECISION_TOKEN")
    if writer_token:
        canonical_numbers = {v["number"] for v in known.values()}
        selected = sorted(canonical_numbers & {issue}) if issue else sorted(canonical_numbers)
        for number in selected:
            value = proposal(api, policy, number, found, decisions)
            if value:
                main_protection(api, policy["repository"], snapshot)
                create_decision_pr(api, GitHub(writer_token), policy, value, snapshot)
    print_changes(
        {
            "discovered": len(found),
            "canonical_issues": len(known),
            "decision_prs_enabled": bool(writer_token),
            "blocked_projects": project_errors,
        }
    )
    if project_errors:
        raise Invalid("Descoberta incompleta nos projetos registados")


def verify_authority_snapshot(api, policy, snapshot):
    repo = policy["repository"]
    main_protection(api, repo, snapshot)
    verify_authority_layout(policy)
    worktree = subprocess.check_output(
        [
            "git",
            "-C",
            str(authority_root()),
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--ignored",
        ],
        timeout=10,
    )
    if worktree:
        raise Invalid("Requer checkout imutável sem alterações locais")
    rewrites = subprocess.check_output(
        [
            "git",
            "-C",
            str(authority_root()),
            "log",
            "--first-parent",
            "--diff-merges=first-parent",
            "--format=",
            "--name-only",
            "--diff-filter=DMRT",
            snapshot,
            "--",
            "decisions/",
        ],
        timeout=20,
    )
    if any(
        line.startswith(b"decisions/") and line.endswith(b".json") for line in rewrites.splitlines()
    ):
        raise Invalid("Histórico administrativo reescreveu uma decisão")
    _, decisions = load_tree(policy)
    approvals = {}
    withdrawals = {}
    rejections = {}
    adoptions = {}
    for path, value in decisions.items():
        grant = prove_merge(api, path, value, policy, snapshot)
        validate_origin(api, grant_record(grant), policy, check_branch=False)
        assert_ticket(api.get(f"repos/{repo}/issues/{grant['issue']}"), grant)
        by_action = {
            "approve": approvals,
            "revoke": withdrawals,
            "reject": rejections,
            "adopt": adoptions,
        }
        by_action[value["action"]][value["request_sha256"]] = grant
    for sha, adoption in adoptions.items():
        approvals[sha]["adoption_sha256"] = adoption["adoption_sha256"]
        approvals[sha]["adoption_commit"] = adoption["merge_commit"]
    return approvals, withdrawals, rejections


def grant_record(grant):
    return {k: v for k, v in grant.items() if k not in ("merge_commit", "pr")}


def deploy(api, policy, snapshot):
    if (
        os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GITHUB_SHA") != snapshot
        or os.environ.get("GITHUB_REPOSITORY") != policy["repository"]
        or os.environ.get("PGMANAGER_ENABLED") != "true"
        or api.get(f"repos/{policy['repository']}").get("visibility") != "private"
    ):
        raise Blocked("Execução operacional requer opt-in e snapshot de main")
    require_private_catalog_authority(api, policy)
    approvals, withdrawals, rejections = verify_authority_snapshot(api, policy, snapshot)
    approvals = {
        sha: grant for sha, grant in approvals.items() if grant["request"]["kind"] not in DEDICATED
    }
    repo = policy["repository"]

    def guard():
        branch = api.get(f"repos/{repo}/branches/main")
        if not branch["protected"] or branch["commit"]["sha"] != snapshot:
            raise GitHubError("Main mudou durante a reconciliação")

    if not approvals:
        for grant in rejections.values():
            guard()
            report(api, policy, grant, {"status": "REJECTED", "pre": "SKIPPED", "post": "SKIPPED"})
        print_changes({})
        return 0

    expected_role = None
    if "environment" in policy:
        from postgres_manager.catalog import Catalog
        from postgres_manager.catalog.provisioning import authorize_provisioning
        from postgres_manager.operations.authority import private_input

        catalog = Catalog(read(private_input("PGMANAGER_CATALOG_FILE"), max_bytes=4 * 1024 * 1024))
        if catalog.new_only and api.get(f"repos/{repo}").get("visibility") != "private":
            raise Blocked("Catálogo new-only requer autoridade privada")
        expected_role = authorize_provisioning(
            catalog, policy, approvals, os.environ["PGMANAGER_SYSTEM_IDENTIFIER"]
        )
    states = reconcile_and_report(
        api,
        policy,
        approvals,
        withdrawals,
        guard,
        snapshot,
        expected_role=expected_role,
        allow_adoption=os.environ.get("PGMANAGER_ADOPTION_ENABLED") == "true",
    )
    print_changes({sha: state["status"] for sha, state in states.items()})
    return int(reconciliation_failed(states))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("validate")
    check.add_argument("--base")
    review = sub.add_parser("verify-pr")
    review.add_argument("number", type=int)
    review.add_argument("--head", required=True)
    discovery = sub.add_parser("requests")
    discovery.add_argument("--issue", default=0, type=int)
    sub.add_parser("projects")
    sub.add_parser("deploy")
    release = sub.add_parser("deploy-release")
    release.add_argument("request_sha256")
    adoption = sub.add_parser("adopt-catalog")
    adoption.add_argument("request_sha256")
    for action in ("stage-security", "execute-maintenance"):
        sub.add_parser(action).add_argument("request_sha256")
    sub.add_parser("verify-main")
    comparison = sub.add_parser("shadow")
    comparison.add_argument("contract")
    for action in ("verify-receipt", "verify-connect-receipt"):
        verification = sub.add_parser(action)
        verification.add_argument("receipt")
        verification.add_argument("binding")
        verification.add_argument("public_key")
        verification.add_argument("main_sha")
        verification.add_argument(
            "--environment", choices=("dev", "prd"), required=action == "verify-connect-receipt"
        )
    for action in ("verify-project-backup", "verify-project-recovery"):
        proof = sub.add_parser(action)
        proof.add_argument("binding")
        proof.add_argument("capture_journal")
        if action == "verify-project-recovery":
            proof.add_argument("restore_journal")
        proof.add_argument("public_key")
    for command in ("sealed-commitment", "verify-sealed-request"):
        sealed = sub.add_parser(command)
        sealed.add_argument("envelope")
        sealed.add_argument(
            "--action",
            required=True,
            choices=(
                "reconcile",
                "deploy-release",
                "adopt-catalog",
                "stage-security",
                "execute-maintenance",
            ),
        )
        if command == "verify-sealed-request":
            sealed.add_argument("--main-sha", required=True)
    pkipre = sub.add_parser("preflight-sealed-security")
    pkipre.add_argument("envelope")
    pkipre.add_argument("--main-sha", required=True)
    pkipre.add_argument("--source-sha", required=True)
    pkistage = sub.add_parser("stage-sealed-security")
    pkistage.add_argument("envelope")
    pkistage.add_argument("--main-sha", required=True)
    pkistage.add_argument("--source-sha", required=True)
    pkistage.add_argument("--private-issue", type=int, required=True)
    pkiexecute = sub.add_parser("execute-sealed-security")
    pkiexecute.add_argument("packet")
    pkiexecute.add_argument("--main-sha", required=True)
    pkiexecute.add_argument("--packet-sha", required=True)
    for command in ("preflight-sealed-provisioning", "execute-sealed-provisioning"):
        provision = sub.add_parser(command)
        provision.add_argument("manifest")
        provision.add_argument("--main-sha", required=True)
        if command == "execute-sealed-provisioning":
            provision.add_argument("--manifest-sha", required=True)
    reporting = sub.add_parser("report-sealed-provisioning")
    reporting.add_argument("manifest")
    reporting.add_argument("--main-sha", required=True)
    reporting.add_argument("--manifest-sha", required=True)
    reporting.add_argument("--incident", required=True)
    reporting.add_argument("--incident-sha", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "shadow":
            from pathlib import Path

            from .adoption import shadow

            observation = shadow(
                os.environ["PGMANAGER_SHADOW_DSN"],
                os.environ["PGMANAGER_SYSTEM_IDENTIFIER"],
                read(Path(args.contract)),
            )
            print_changes(observation)
            return 0
        if args.command in {"verify-receipt", "verify-connect-receipt"}:
            from pathlib import Path

            verifier = (
                verify_connect_receipt if args.command == "verify-connect-receipt" else verify
            )
            verified = verifier(
                read(Path(args.receipt)),
                args.public_key,
                read(Path(args.binding)),
                args.main_sha,
                environment=args.environment,
            )
            print(canonical(verified).decode())
            return 0
        if args.command in {"verify-project-backup", "verify-project-recovery"}:
            from pathlib import Path

            from postgres_manager.operations.project_recovery_proof import (
                verify_project_backup,
                verify_project_recovery,
            )

            binding = read(Path(args.binding))
            capture = read(Path(args.capture_journal))
            key = Path(args.public_key)
            report = (
                verify_project_recovery(binding, capture, read(Path(args.restore_journal)), key)
                if args.command == "verify-project-recovery"
                else verify_project_backup(binding, capture, key)
            )
            print(canonical(report).decode())
            return 0
        policy = authority()
        if args.command == "execute-sealed-security":
            from pathlib import Path

            from postgres_manager.security.sealed_execution import execute_sealed_security

            return execute_sealed_security(
                api_client(), policy, Path(args.packet), args.main_sha, args.packet_sha
            )
        if args.command == "stage-sealed-security":
            from pathlib import Path

            from postgres_manager.security.sealed_execution import stage_sealed_security

            from .sealed_approvals import read_envelope

            return stage_sealed_security(
                api_client(),
                policy,
                read_envelope(Path(args.envelope)),
                args.main_sha,
                args.source_sha,
                args.private_issue,
            )
        if args.command == "preflight-sealed-provisioning":
            from pathlib import Path

            from .sealed_provisioning import preflight_sealed_provisioning

            print_changes(
                preflight_sealed_provisioning(
                    api_client(), policy, Path(args.manifest), args.main_sha
                )
            )
            return 0
        if args.command == "execute-sealed-provisioning":
            from collections import Counter
            from pathlib import Path

            from .sealed_provisioning import execute_sealed_provisioning

            states = execute_sealed_provisioning(
                api_client(), policy, Path(args.manifest), args.main_sha, args.manifest_sha
            )
            print_changes(dict(Counter(state["status"] for state in states.values())))
            return int(reconciliation_failed(states))
        if args.command == "report-sealed-provisioning":
            from pathlib import Path

            from .sealed_reporting import report_sealed_provisioning

            print_changes(
                report_sealed_provisioning(
                    api_client(),
                    policy,
                    Path(args.manifest),
                    args.main_sha,
                    args.manifest_sha,
                    Path(args.incident),
                    args.incident_sha,
                )
            )
            return 0
        if args.command == "preflight-sealed-security":
            from pathlib import Path

            from postgres_manager.security.preflight import preflight_sealed_security

            from .sealed_approvals import read_envelope

            print_changes(
                preflight_sealed_security(
                    api_client(),
                    policy,
                    read_envelope(Path(args.envelope)),
                    args.main_sha,
                    args.source_sha,
                )
            )
            return 0
        if args.command in ("sealed-commitment", "verify-sealed-request"):
            from pathlib import Path

            from .sealed_approvals import private_commitment, read_envelope, verify_public_approval

            commitment = private_commitment(
                read_envelope(Path(args.envelope)),
                policy,
                action=args.action,
                system_identifier=os.environ.get("PGMANAGER_SYSTEM_IDENTIFIER"),
            )
            if args.command == "sealed-commitment":
                print(commitment)
            else:
                print_changes(verify_public_approval(api_client(), args.main_sha, commitment))
            return 0
        if args.command == "validate":
            verify_authority_layout(policy)
            items, decisions = load_tree(policy)
            if args.base:
                immutable_changes(args.base, revision())
            print_changes({"requests": len(items), "decisions": len(decisions)})
            return 0
        api = api_client()
        if args.command == "verify-pr":
            verify_authority_layout(policy)
            check_pull(api, policy, args.number, args.head)
        elif args.command == "verify-main":
            main_protection(api, policy["repository"], revision())
            verify_authority_layout(policy)
        elif args.command == "requests":
            verify_authority_layout(policy)
            requests(api, policy, revision(), args.issue)
        elif args.command == "projects":
            verify_authority_layout(policy)
            sync_projects(api, GitHub(os.environ.get("PROJECTS_TOKEN")), policy)
        elif args.command == "deploy":
            return deploy(api, policy, revision())
        elif args.command == "deploy-release":
            from postgres_manager.deployments.release import deploy_release

            return deploy_release(
                api, policy, revision(), args.request_sha256, verify_authority_snapshot
            )
        elif args.command == "adopt-catalog":
            from postgres_manager.catalog.adoption import adopt_catalog

            return adopt_catalog(
                api, policy, revision(), args.request_sha256, verify_authority_snapshot
            )
        elif args.command == "stage-security":
            from postgres_manager.security.requests import stage_security

            return stage_security(
                api, policy, revision(), args.request_sha256, verify_authority_snapshot
            )
        elif args.command == "execute-maintenance":
            from postgres_manager.operations.requests import execute_maintenance

            return execute_maintenance(
                api, policy, revision(), args.request_sha256, verify_authority_snapshot
            )
        return 0
    except (ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
    except (psycopg.Error, OSError, subprocess.SubprocessError, KeyError):
        print(
            "Falha na dependência Git, PostgreSQL, OpenSSL ou configuração privada", file=sys.stderr
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
