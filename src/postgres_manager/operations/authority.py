"""Precondições comuns às operações dedicadas do runner privado."""

import os
import re
from pathlib import Path

from scripts.pgmanager.contracts import Invalid
from scripts.pgmanager.postgres import Blocked


def private_input(name):
    path = Path(os.environ[name])
    if (
        not path.is_absolute()
        or path.is_symlink()
        or not path.is_file()
        or path.stat().st_uid != os.getuid()
        or path.stat().st_mode & 0o077
    ):
        raise Blocked("Ficheiro de operação privada ausente ou inseguro")
    return path


def approved_job(api, policy, snapshot_sha, sha, kind, verify_authority):
    repository = policy["repository"]
    if (
        not re.fullmatch(r"[a-f0-9]{64}", sha)
        or os.environ.get("PGMANAGER_ENABLED") != "true"
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GITHUB_SHA") != snapshot_sha
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or api.get(f"repos/{repository}").get("visibility") != "private"
    ):
        raise Blocked("Execução exige a main administrativa privada e protegida")
    approvals, withdrawals, _ = verify_authority(api, policy, snapshot_sha)
    grant = approvals.get(sha)
    if not grant or sha in withdrawals or grant["request"]["kind"] != kind:
        raise Invalid("Pedido sem aprovação válida")

    def guard():
        tip = api.get(f"repos/{repository}/branches/main")
        if not tip["protected"] or tip["commit"]["sha"] != snapshot_sha:
            raise Blocked("Revisão administrativa mudou; voltar a validar o pedido")

    return grant, guard


def instance_job(api, policy, revision, sha, kind, verify_authority):
    from scripts.pgmanager.contracts import digest, read

    from ..catalog import Catalog

    grant, guard = approved_job(api, policy, revision, sha, kind, verify_authority)
    catalog_file = private_input("PGMANAGER_CATALOG_FILE")
    catalog = Catalog(read(catalog_file, max_bytes=4 * 1024 * 1024))
    spec = grant["request"]["spec"]
    instance = catalog.get("instances", spec["instance"])
    if (
        instance["id"] != spec["instance"]
        or instance["environment"] != spec["environment"]
        or digest(catalog.value) != spec["catalog_sha256"]
    ):
        raise Blocked("Instância ou catálogo difere do pedido protegido")
    return grant, guard, catalog, instance


def job_receipt(grant, key, revision, evidence):
    from datetime import datetime, timezone

    from scripts.pgmanager.contracts import digest
    from scripts.pgmanager.receipts import sign

    item = grant["request"]
    spec = item["spec"]
    scope = {}
    if system_identifier := grant.get("system_identifier"):
        scope["scope"] = {
            "environment": spec["environment"],
            "system_identifier_sha256": digest(system_identifier),
        }
    return sign(
        key,
        {
            "version": 1,
            "project": item["project"],
            "instance": spec["instance"],
            "request_sha256": grant["request_sha256"],
            "manager_commit": revision,
            "decision_commit": grant["merge_commit"],
            "decision_pr": grant["pr"],
            "issue": grant["issue"],
            "status": "VERIFIED",
            "pre": "PASS",
            "post": "PASS",
            "verified_at": datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "resource": {
                "kind": item["kind"],
                "instance": spec["instance"],
                "environment": spec["environment"],
                "action": spec["action"],
                "evidence_sha256": digest(evidence),
            },
            "run": os.environ["GITHUB_RUN_ID"],
            **scope,
        },
    )
