"""Authorize a private request with a commitment reviewed in the public Manager."""

import os
import re
import stat
import subprocess
from base64 import b64decode
from collections import defaultdict
from pathlib import Path

from .contracts import DEDICATED, ROOT, Invalid, digest, load, request, validate
from .git_state import protected_review, verified_commit
from .github import PUBLIC_MANAGER as MANAGER
from .github import main_protection

DIRECTORY = "sealed-approvals/"
HASH = re.compile(r"[0-9a-f]{64}")
OID = re.compile(r"[0-9a-f]{40}")
JOBS = {
    "adopt-catalog": "catalog-adoption",
    "deploy-release": "sql-release",
    "execute-maintenance": "maintenance-operation",
    "stage-security": "security-operation",
}


def code_git(*args):
    # Read the public checkout even when called from a private checkout or hook.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return subprocess.check_output(["git", "-C", str(ROOT), *args], env=env, timeout=30)


def public_path(commitment):
    if not HASH.fullmatch(commitment):
        raise Invalid("A aprovação pública exige uma impressão digital SHA-256")
    return DIRECTORY + commitment


def public_policy(revision):
    policy = load(code_git("show", f"{revision}:policies/authority.json"))
    validate(policy, "policy")
    if policy["repository"] != MANAGER:
        raise Invalid("A aprovação opaca exige a autoridade pública do Manager")
    return policy


def read_envelope(path: Path):
    if not path.is_absolute() or path.is_relative_to(ROOT) or path.resolve(strict=True) != path:
        raise Invalid("O envelope exige um caminho privado absoluto")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Invalid("O envelope exige um ficheiro regular de acesso exclusivo do operador")
        return load(stream.read(65537))


def private_commitment(value, policy, *, action, system_identifier):
    if (
        not isinstance(value, dict)
        or value.keys()
        != {
            "version",
            "nonce",
            "action",
            "environment",
            "instance",
            "system_identifier",
            "policy_sha256",
            "request",
        }
        or type(value["version"]) is not int
        or value["version"] != 1
        or not isinstance(value["nonce"], str)
        or not HASH.fullmatch(value["nonce"])
        or value["environment"] not in ("dev", "prd")
        or not isinstance(system_identifier, str)
        or not re.fullmatch(r"[0-9]{1,20}", system_identifier)
        or value["policy_sha256"] != digest(policy)
        or (value["action"], value["environment"], value["instance"], value["system_identifier"])
        != (action, policy.get("environment"), policy["instance"], system_identifier)
    ):
        raise Invalid("O envelope diverge do âmbito privado da operação")
    item = request(value["request"], policy=policy)
    spec = item["spec"]
    if (
        item["project"] not in policy["projects"]
        or (action == "reconcile" and item["kind"] in DEDICATED)
        or (action != "reconcile" and JOBS.get(action) != item["kind"])
        or spec.get("instance", value["instance"]) != value["instance"]
        or spec.get("environment", value["environment"]) != value["environment"]
    ):
        raise Invalid("O pedido privado não corresponde à operação, instância ou ambiente")
    return digest(value)


def blob_at(revision, path):
    name = code_git("ls-tree", revision, "--", path)
    if not name.startswith(b"100644 blob ") or not name.endswith(b"\t" + path.encode() + b"\n"):
        raise Invalid("A impressão digital pública está ausente, revogada ou tem tipo inválido")
    recorded = code_git("show", f"{revision}:{path}")
    if recorded != path.removeprefix(DIRECTORY).encode() + b"\n":
        raise Invalid("O registo público deve conter apenas a impressão digital")


def branch_history(snapshot, path):
    return (
        code_git("log", "--full-history", "--first-parent", "--format=%H", snapshot, "--", path)
        .decode()
        .splitlines()
    )


def check_public_pull(api, snapshot, head, changes):
    paths = [(file["filename"], file["status"]) for file in changes]
    if not 1 <= len(paths) <= 40 or len({path for path, _ in paths}) != len(paths):
        raise Invalid("O PR de aprovações opacas exige de 1 a 40 entradas distintas")
    for path, status in paths:
        if not path.startswith(DIRECTORY) or public_path(path.removeprefix(DIRECTORY)) != path:
            raise Invalid("O PR de aprovações opacas só admite impressões digitais")
        history = branch_history(snapshot, path)
        if status == "removed":
            blob_at(snapshot, path)
            if len(history) == 1:
                continue
        if status == "added" and not history:
            entry = api.get(f"repos/{MANAGER}/contents/{path}?ref={head}")
            expected = path.removeprefix(DIRECTORY) + "\n"
            if (
                entry.get("type") == "file"
                and entry.get("encoding") == "base64"
                and entry.get("size") == len(expected)
                and b64decode(entry["content"]) == expected.encode()
            ):
                continue
        raise Invalid("A aprovação pública exige adição nova ou retirada definitiva")


def verify_public_approval(api, snapshot, commitment):
    return verify_public_approvals(api, snapshot, [commitment])[commitment]


def verify_public_approvals(api, snapshot, commitments):
    if not OID.fullmatch(snapshot):
        raise Invalid("É necessário um SHA Git completo da main pública")
    policy = public_policy(snapshot)
    main_protection(api, MANAGER, snapshot)
    by_merge = defaultdict(dict)
    for commitment in commitments:
        path = public_path(commitment)
        blob_at(snapshot, path)
        history = branch_history(snapshot, path)
        if len(history) != 1:
            raise Invalid("A impressão digital exige uma única adição assinada")
        by_merge[history[0]][path] = commitment

    proofs = verify_public_changes(api, policy, snapshot, by_merge, "added")
    main_protection(api, MANAGER, snapshot)
    return proofs


def verify_public_withdrawals(api, snapshot, commitments):
    if not OID.fullmatch(snapshot):
        raise Invalid("É necessário um SHA Git completo da main pública")
    policy = public_policy(snapshot)
    main_protection(api, MANAGER, snapshot)
    additions, removals = defaultdict(dict), defaultdict(dict)
    for commitment in commitments:
        path = public_path(commitment)
        history = branch_history(snapshot, path)
        if len(history) != 2 or code_git("ls-tree", snapshot, "--", path):
            raise Invalid("A retirada exige a adição original e uma remoção definitiva")
        removed, added = history
        blob_at(added, path)
        additions[added][path] = commitment
        removals[removed][path] = commitment

    proofs = verify_public_changes(api, policy, snapshot, additions, "added")
    withdrawals = verify_public_changes(api, policy, snapshot, removals, "removed")
    main_protection(api, MANAGER, snapshot)
    return {commitment: proof | withdrawals[commitment] for commitment, proof in proofs.items()}


def verify_public_changes(api, policy, snapshot, by_merge, status):
    proofs = {}
    action = "approval" if status == "added" else "withdrawal"
    for merge, paths in by_merge.items():
        if not verified_commit(api, MANAGER, merge):
            raise Invalid("As alterações à impressão digital exigem assinatura verificada")
        number = approved_public_pull(api, policy, merge, paths.keys(), status)
        for commitment in paths.values():
            proofs[commitment] = {
                "commitment": commitment,
                "revision": snapshot,
                f"{action}_pr": number,
                f"{action}_commit": merge,
            }
    return proofs


def approved_public_pull(api, policy, merge, expected_paths, status):
    for summary in api.pages(f"repos/{MANAGER}/commits/{merge}/pulls"):
        pull = api.get(f"repos/{MANAGER}/pulls/{summary['number']}")
        actor = (pull.get("merged_by") or {}).get("login")
        if (
            pull.get("merged")
            and pull.get("merge_commit_sha") == merge
            and pull["base"]["ref"] == "main"
            and pull["base"]["repo"]["full_name"] == MANAGER
            and pull["head"]["repo"]["full_name"] == MANAGER
            and actor in policy["administrators"]
            and api.permission(MANAGER, actor) == "admin"
            and verified_commit(api, MANAGER, pull["head"]["sha"])
            and protected_review(api, MANAGER, pull)
        ):
            paths = list(api.pages(f"repos/{MANAGER}/pulls/{pull['number']}/files"))
            changed = {row["filename"] for row in paths if row["status"] == status}
            if len(paths) != pull["changed_files"] or not expected_paths <= changed:
                continue
            first_parent = code_git("rev-parse", f"{merge}^1").decode().strip()
            check_public_pull(api, first_parent, pull["head"]["sha"], paths)
            return pull["number"]
    raise Invalid("A impressão digital não tem PR aprovado de proveniência verificável")
