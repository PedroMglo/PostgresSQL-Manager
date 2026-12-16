"""Qualify and reconcile dependency-closed sealed resource batches."""

import os
import re
from pathlib import Path

from postgres_manager.catalog import Catalog
from postgres_manager.catalog.provisioning import authorize_provisioning
from postgres_manager.operations.authority import private_input

from .contracts import ROOT, Invalid, digest, plan, read
from .git_state import authority_root, git, revision, verified_commit, verify_authority_layout
from .github import assert_ticket, consumer_reader, main_protection, validate_origin
from .postgres import Blocked
from .reconcile import reconcile_and_report
from .sealed_approvals import (
    HASH,
    MANAGER,
    OID,
    code_git,
    private_commitment,
    read_envelope,
    verify_public_approvals,
)


def qualify_sealed_provisioning(api, policy, manifest: Path, snapshot, *, manifest_sha=None):
    batch = read_envelope(manifest)
    if manifest_sha is not None and digest(batch) != manifest_sha:
        raise Invalid("O manifesto privado diverge do digest selecionado no job")
    if (
        not isinstance(batch, dict)
        or batch.keys() != {"version", "requests"}
        or type(batch["version"]) is not int
        or batch["version"] != 1
        or not isinstance(batch["requests"], list)
        or not batch["requests"]
    ):
        raise Invalid("O plano privado exige uma lista de pedidos de provisionamento")
    repository = policy["repository"]
    if api.get(f"repos/{repository}").get("visibility") != "private":
        raise Invalid("O plano selado exige a autoridade privada dos pedidos completos")
    system_identifier = os.environ.get("PGMANAGER_SYSTEM_IDENTIFIER")
    catalog = Catalog(read(private_input("PGMANAGER_CATALOG_FILE"), max_bytes=4 * 1024 * 1024))
    if not catalog.new_only:
        raise Invalid("O plano selado exige um catálogo de provisionamento new-only")
    approvals = {}
    commitments = {}
    issues = set()
    private_sources = set()
    for entry in batch["requests"]:
        if (
            not isinstance(entry, dict)
            or entry.keys() != {"request_sha256", "source", "issue"}
            or not isinstance(entry["request_sha256"], str)
            or not HASH.fullmatch(entry["request_sha256"])
            or entry["request_sha256"] in approvals
            or type(entry["issue"]) is not int
            or entry["issue"] < 1
            or entry["issue"] in issues
        ):
            raise Invalid("Identidade inválida ou duplicada no plano privado")
        sha = entry["request_sha256"]
        envelope = read_envelope(manifest.parent / f"{sha}.json")
        commitment = private_commitment(
            envelope, policy, action="reconcile", system_identifier=system_identifier
        )
        decision = entry | {"version": 1, "action": "approve", "request": envelope["request"]}
        validate_origin(api, decision, policy)
        source_repository = decision["source"]["repository"]
        if source_repository not in private_sources:
            reader = consumer_reader(api, policy, source_repository)
            if reader.get(f"repos/{source_repository}").get("visibility") != "private":
                raise Invalid(
                    "O plano selado exige que os pedidos completos fiquem em origem privada"
                )
            private_sources.add(source_repository)
        assert_ticket(api.get(f"repos/{repository}/issues/{entry['issue']}"), decision)
        commitments[sha] = commitment
        approvals[sha] = decision
        issues.add(entry["issue"])
    ordered = plan({sha: grant["request"] for sha, grant in approvals.items()}, policy=policy)
    expected_role = authorize_provisioning(catalog, policy, approvals, system_identifier)
    proofs = verify_public_approvals(api, snapshot, commitments.values())
    for sha, approval in approvals.items():
        proof = proofs[commitments[sha]]
        approval.update(pr=proof["approval_pr"], merge_commit=proof["approval_commit"])
    return approvals, ordered, expected_role


def preflight_sealed_provisioning(api, policy, manifest: Path, snapshot):
    _, ordered, _ = qualify_sealed_provisioning(api, policy, manifest, snapshot)
    return {
        "preflight": "PASS",
        "operation": "READ_ONLY",
        "environment": policy["environment"],
        "revision": snapshot,
        "requests": len(ordered),
        "order_sha256": digest(ordered),
    }


def execute_sealed_provisioning(api, policy, manifest: Path, snapshot, manifest_sha):
    root = f"repos/{policy['repository']}"
    checkout = authority_root()
    if (
        os.environ.get("PGMANAGER_ENABLED") != "true"
        or os.environ.get("PGMANAGER_SEALED_PROVISIONING_ENABLED") != "true"
        or os.environ.get("GITHUB_REPOSITORY") != policy["repository"]
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or not re.fullmatch(r"[0-9]+", os.environ.get("GITHUB_RUN_ID", ""))
        or checkout == ROOT
        or manifest.is_relative_to(checkout)
    ):
        raise Blocked("O provisionamento selado exige um job da autoridade privada e opt-in")
    private_revision = revision()
    code = code_git("rev-parse", "HEAD").decode().strip()
    if (
        os.environ.get("GITHUB_SHA") != private_revision
        or not OID.fullmatch(snapshot)
        or code_git("merge-base", code, snapshot).decode().strip() != code
        or not verified_commit(api, MANAGER, code)
        or code_git("status", "--porcelain", "--untracked-files=all", "--ignored")
        or git("status", "--porcelain", "--untracked-files=all", "--ignored")
    ):
        raise Blocked("O provisionamento selado exige checkouts fixados e limpos")
    verify_authority_layout(policy)

    approvals, _, expected_role = qualify_sealed_provisioning(
        api, policy, manifest, snapshot, manifest_sha=manifest_sha
    )

    def guard():
        main_protection(api, MANAGER, snapshot)
        if (
            api.get(f"{root}/branches/main")["commit"]["sha"] != private_revision
            or api.get(root).get("visibility") != "private"
        ):
            raise Blocked("A autoridade privada mudou durante o provisionamento selado")

    return reconcile_and_report(
        api, policy, approvals, {}, guard, snapshot, expected_role=expected_role
    )
