"""Registo protegido de adoção a partir de uma observação sem escrita SQL."""

import os
from datetime import datetime, timezone
from pathlib import Path

from scripts.pgmanager.contracts import digest, read
from scripts.pgmanager.github import report
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.receipts import sign

from ..operations.authority import approved_job, private_input
from ..operations.state import atomic_json, private_dir
from . import KINDS, Catalog
from .reconcile import collect, plan


def adoption_rows(catalog, grant, observed, ledger):
    if catalog.new_only:
        raise Blocked("Política do catálogo interdita adoção")
    spec = grant["request"]["spec"]
    instance = catalog.get("instances", spec["instance"])
    if (
        digest(catalog.value) != spec["catalog_sha256"]
        or digest(observed) != spec["observed_sha256"]
        or instance["environment"] != spec["environment"]
    ):
        raise Blocked("Catálogo, ambiente ou observação diverge da aprovação")
    comparison = plan(catalog, spec["instance"], observed, ledger)
    changes = {}
    for identity in spec["resources"]:
        kind, key = identity["kind"], identity["id"]
        resource = catalog.get(KINDS[kind], key)
        project = catalog.get("projects", resource["project"])
        if (
            resource["instance"] != instance["id"]
            or project["repository"] != grant["source"]["repository"]
        ):
            raise Blocked("Adoção fora do âmbito aprovado")
        match = next((row for row in comparison["resources"] if row["resource"] == identity), None)
        if match is None or match["status"] not in {"adoption_required", "in_sync"}:
            raise Blocked("Adoção exige um recurso gerido existente com atributos conformes")
        changes[f"{instance['id']}/{kind}/{key}"] = {
            field: match[field] for field in ("desired_sha256", "observed_sha256")
        }
    return changes


def adopt_catalog(api, policy, revision, sha, verify_authority):
    grant, guard = approved_job(api, policy, revision, sha, "catalog-adoption", verify_authority)
    catalog = Catalog(read(private_input("PGMANAGER_CATALOG_FILE"), max_bytes=4 * 1024 * 1024))
    private_input("PGSERVICEFILE")
    key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
    directory = Path(os.environ["PGMANAGER_CATALOG_STATE"])
    private_dir(directory)
    manifest = directory / "adoptions.json"
    previous = read(manifest, max_bytes=4 * 1024 * 1024) if manifest.exists() else {"resources": {}}
    spec = grant["request"]["spec"]
    guard()
    observed = collect(catalog, spec["instance"], spec["instance"])
    changes = adoption_rows(catalog, grant, observed, previous["resources"])
    guard()
    state = {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}
    receipt = sign(
        key,
        {
            "version": 1,
            "project": grant["request"]["project"],
            "instance": spec["instance"],
            "request_sha256": sha,
            "manager_commit": revision,
            "decision_commit": grant["merge_commit"],
            "decision_pr": grant["pr"],
            "issue": grant["issue"],
            **state,
            "verified_at": datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "resource": {
                "kind": "catalog-adoption",
                "instance": spec["instance"],
                "environment": spec["environment"],
                "observed_sha256": spec["observed_sha256"],
                "catalog_sha256": spec["catalog_sha256"],
            },
            "run": os.environ["GITHUB_RUN_ID"],
        },
    )
    atomic_json(manifest, {"resources": previous["resources"] | changes, "last_receipt": receipt})
    report(api, policy, grant, state, receipt)
    return 0
