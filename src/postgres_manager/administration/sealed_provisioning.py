"""Qualify a dependency-closed sealed resource batch without connecting to PostgreSQL."""

import os
from pathlib import Path

from postgres_manager.catalog import Catalog
from postgres_manager.catalog.provisioning import authorize_provisioning
from postgres_manager.operations.authority import private_input

from .contracts import Invalid, digest, plan, read
from .github import assert_ticket, consumer_reader, main_protection, validate_origin
from .sealed_approvals import (
    HASH,
    MANAGER,
    private_commitment,
    read_envelope,
    verify_public_approval,
)


def preflight_sealed_provisioning(api, policy, manifest: Path, snapshot):
    batch = read_envelope(manifest)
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
        verify_public_approval(api, snapshot, commitment)
        approvals[sha] = decision
        issues.add(entry["issue"])
    ordered = plan({sha: grant["request"] for sha, grant in approvals.items()}, policy=policy)
    authorize_provisioning(catalog, policy, approvals, system_identifier)
    main_protection(api, MANAGER, snapshot)
    return {
        "preflight": "PASS",
        "operation": "READ_ONLY",
        "environment": policy["environment"],
        "revision": snapshot,
        "requests": len(ordered),
        "order_sha256": digest(ordered),
    }
