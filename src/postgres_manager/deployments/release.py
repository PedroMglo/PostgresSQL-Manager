"""Governação Sqitch com decisão GitOps v1 e prova DEV para a promoção."""

import base64
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.pgmanager.contracts import Invalid, canonical, digest, read, validate
from scripts.pgmanager.github import report
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.receipts import crypto, sign

from ..adapters.postgres import confirm_instance, connection
from ..adapters.sqitch import run, snapshot
from ..catalog import Catalog
from ..operations.state import atomic_json, private_dir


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


def scope(catalog, grant):
    item = grant["request"]
    spec = item["spec"]
    binding = catalog.get("bindings", spec["binding"])
    instance = catalog.get("instances", binding["instance"])
    project = catalog.get("projects", binding["project"])
    database = catalog.get("databases", binding["database"])["name"]
    schema = catalog.get("schemas", binding["schema"])["name"]
    role = catalog.get("roles", binding["role"])
    if (
        digest(catalog.value) != spec["catalog_sha256"]
        or binding["instance"] != spec["instance"]
        or project["repository"] != grant["source"]["repository"]
        or spec["environment"] != instance["environment"]
        or database != spec["database"]
        or schema != spec["schema"]
        or spec["registry"] in {schema, "public", "information_schema", "manager_internal"}
        or spec["registry"].startswith("pg_")
        or binding["manager"] != "sqitch"
        or not role["login"]
    ):
        raise Blocked("Release fora do catálogo aprovado")
    return instance, role["name"]


def preflight(db, instance, role, spec):
    observed = confirm_instance(db, instance, spec["database"], write=True)
    params = db.info.get_parameters()
    host = params.get("host", "")
    if (
        observed["role"] != role
        or not host
        or "," in host
        or (
            not host.startswith("/")
            and (params.get("sslmode") != "verify-full" or not db.pgconn.ssl_in_use)
        )
    ):
        raise Blocked("Identidade ou ligação TLS da role Sqitch incompatível")
    row = db.execute(
        """
        SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
               OR has_database_privilege(current_user, current_database(), 'CREATE')
               OR EXISTS (SELECT FROM pg_auth_members WHERE member = r.oid)
               OR EXISTS (SELECT FROM pg_namespace n WHERE nspname NOT IN (%s, %s)
                          AND has_schema_privilege(n.oid, 'CREATE')) AS elevated,
               EXISTS (SELECT FROM pg_namespace WHERE nspname = %s AND nspowner = r.oid)
               AND EXISTS (SELECT FROM pg_namespace WHERE nspname = %s AND nspowner = r.oid)
               AND to_regclass(format('%%I.changes', %s)) IS NOT NULL AS ready
        FROM pg_roles r WHERE rolname = current_user
        """,
        (spec["schema"], spec["registry"], spec["schema"], spec["registry"], spec["registry"]),
    ).fetchone()
    if row["elevated"] or not row["ready"]:
        raise Blocked("Role Sqitch excessiva ou registry/schema por preparar")


def verify_dev(spec, repository, project):
    if spec["environment"] == "dev":
        return
    receipt = read(private_input("PGMANAGER_DEV_RECEIPT_FILE"))
    validate(receipt, "signed_receipt")
    payload = receipt["payload"]
    proof = payload["resource"]
    signature = base64.b64decode(receipt["signature"], validate=True)
    crypto(
        "-verify",
        private_input("PGMANAGER_DEV_RECEIPT_PUBLIC_KEY_FILE"),
        canonical(payload),
        signature,
    )
    if (
        digest(receipt) != spec["dev_receipt_sha256"]
        or payload["pre"] != "PASS"
        or payload["post"] != "PASS"
        or payload["project"] != project
        or proof["kind"] != "sql-release"
        or proof["environment"] != "dev"
        or proof["instance"] == spec["instance"]
        or proof["source_repository"] != repository
        or proof["source_commit"] != spec["revision"]
        or proof["release_tag"] != spec["tag"]
        or proof["plan_dir"] != spec["plan_dir"]
    ):
        raise Blocked("Recibo DEV fora do âmbito da promoção")


def deploy_release(api, policy, snapshot_sha, sha, verify_authority):
    repository = policy["repository"]
    if (
        not re.fullmatch(r"[a-f0-9]{64}", sha)
        or os.environ.get("PGMANAGER_ENABLED") != "true"
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GITHUB_SHA") != snapshot_sha
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or api.get(f"repos/{repository}").get("visibility") != "private"
    ):
        raise Blocked("Release requer execução autorizada na main administrativa privada")
    approvals, withdrawals, _ = verify_authority(api, policy, snapshot_sha)
    grant = approvals.get(sha)
    if not grant or sha in withdrawals or grant["request"]["kind"] != "sql-release":
        raise Invalid("Pedido de release sem aprovação válida")
    spec = grant["request"]["spec"]
    origin = grant["source"]["repository"]
    ancestor = api.get(f"repos/{origin}/compare/{spec['revision']}...{grant['source']['commit']}")
    if ancestor["merge_base_commit"]["sha"] != spec["revision"]:
        raise Invalid("Revisão do plano fora do histórico aprovado")
    instance, role = scope(Catalog(read(private_input("PGMANAGER_CATALOG_FILE"))), grant)
    verify_dev(spec, origin, grant["request"]["project"])

    service_file = private_input("PGSERVICEFILE")
    receipt_key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
    dossier = Path(os.environ["PGMANAGER_RELEASE_STATE"])
    private_dir(dossier)
    crypto("-sign", receipt_key, b"postgresql-manager release preflight")

    def guard():
        tip = api.get(f"repos/{repository}/branches/main")
        if not tip["protected"] or tip["commit"]["sha"] != snapshot_sha:
            raise Blocked("Revisão administrativa mudou; voltar a validar o pedido")

    # O serviço com o mesmo identificador do binding usa a role de deployment.
    # A identidade é confirmada em PRE e POST antes da emissão de recibo.
    service = spec["binding"]
    dbname = spec["database"]
    guard()
    with connection(service, dbname) as db:
        preflight(db, instance, role, spec)
    source = Path(os.environ["PGMANAGER_SOURCE_ROOT"]) / origin
    with TemporaryDirectory(prefix="pgmanager-sqitch-") as path:
        bundle = Path(path)
        snapshot(source, spec["revision"], spec["plan_dir"], bundle)
        guard()
        run(bundle, "deploy", service_file, service, dbname, spec["registry"], spec["tag"])
        run(bundle, "verify", service_file, service, dbname, spec["registry"], spec["tag"])
    with connection(service, dbname) as db:
        preflight(db, instance, role, spec)
    guard()
    receipt = sign(
        receipt_key,
        {
            "version": 1,
            "project": grant["request"]["project"],
            "instance": instance["id"],
            "request_sha256": sha,
            "manager_commit": snapshot_sha,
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
                "kind": "sql-release",
                "instance": instance["id"],
                "environment": spec["environment"],
                "source_commit": spec["revision"],
                "source_repository": origin,
                "release_tag": spec["tag"],
                "plan_dir": spec["plan_dir"],
                "binding": spec["binding"],
                "database": dbname,
                "schema": spec["schema"],
            },
            "run": os.environ["GITHUB_RUN_ID"],
        },
    )
    atomic_json(dossier / f"{sha}.json", receipt)
    report(api, policy, grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}, receipt)
    return 0
