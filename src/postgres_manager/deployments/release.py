"""Governação Sqitch com decisão GitOps v1 e prova DEV para a promoção."""

import base64
import os
from datetime import datetime, timezone
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory

from scripts.pgmanager.contracts import ROOT, Invalid, canonical, digest, read, validate
from scripts.pgmanager.github import PUBLIC_MANAGER, consumer_reader, report
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.receipts import crypto, preflight_key, sign
from scripts.pgmanager.sealed_approvals import code_git

from ..adapters.postgres import confirm_instance, connection
from ..adapters.sqitch import run, snapshot
from ..catalog import Catalog
from ..operations.authority import approved_job, private_input
from ..operations.state import atomic_json, private_dir


def release_schema_names(spec):
    return sorted([spec["schema"], *spec.get("additional_schemas", [])])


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
        or release_schema_names(spec) != catalog.binding_schema_names(binding)
        or (
            "registry" in binding
            and catalog.get("schemas", binding["registry"])["name"] != spec["registry"]
        )
        or spec["registry"]
        in [*release_schema_names(spec), "public", "information_schema", "manager_internal"]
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
        or params.get("hostaddr")
        or (
            not host.startswith("/")
            and (params.get("sslmode") != "verify-full" or not db.pgconn.ssl_in_use)
        )
    ):
        raise Blocked("Identidade ou ligação TLS da role Sqitch incompatível")
    table_writes = "INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER"
    if instance["major"] >= 17:
        table_writes += ",MAINTAIN"
    schemas = [*release_schema_names(spec), spec["registry"]]
    row = db.execute(
        """
        WITH outside_scope AS (
            SELECT oid, nspowner FROM pg_namespace
            WHERE nspname <> ALL(%(schemas)s::text[]) AND nspname <> 'information_schema'
              AND left(nspname, 3) <> 'pg_'
        )
        SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
               OR has_database_privilege(current_user, current_database(), 'CREATE')
               OR EXISTS (SELECT FROM pg_auth_members WHERE member = r.oid)
               OR EXISTS (SELECT FROM outside_scope n
                          WHERE n.nspowner = r.oid OR has_schema_privilege(n.oid, 'CREATE'))
               OR EXISTS (
                   SELECT FROM pg_class c JOIN outside_scope n ON n.oid = c.relnamespace
                   WHERE c.relowner = r.oid OR CASE
                       WHEN c.relkind IN ('r', 'p', 'v', 'm', 'f') THEN
                           has_table_privilege(c.oid, %(table_writes)s)
                           OR has_any_column_privilege(c.oid, 'INSERT,UPDATE,REFERENCES')
                       WHEN c.relkind = 'S' THEN has_sequence_privilege(c.oid, 'USAGE,UPDATE')
                       ELSE false
                   END
               )
               OR EXISTS (
                   SELECT FROM pg_proc p JOIN outside_scope n ON n.oid = p.pronamespace
                   WHERE p.proowner = r.oid OR (p.prosecdef AND has_function_privilege(p.oid, 'EXECUTE'))
               ) AS elevated,
               (SELECT count(*) FROM pg_namespace
                WHERE nspname = ANY(%(schemas)s::text[]) AND nspowner = r.oid) = cardinality(%(schemas)s::text[])
               AND to_regclass(format('%%I.changes', %(registry)s::text)) IS NOT NULL AS ready
        FROM pg_roles r WHERE rolname = current_user
        """,
        {"schemas": schemas, "registry": spec["registry"], "table_writes": table_writes},
    ).fetchone()
    if row["elevated"] or not row["ready"]:
        raise Blocked("Role Sqitch excessiva ou registry/schema por preparar")


def artifact_source(api, policy, grant, binding):
    spec = grant["request"]["spec"]
    if binding.get("managed_plan") == "domain-audit":
        if spec["plan_dir"] != "deployments/domain-audit":
            raise Invalid("O binding de auditoria exige o plano domain-audit do Manager")
        try:
            code_git("merge-base", "--is-ancestor", spec["revision"], "HEAD")
        except CalledProcessError:
            raise Invalid(
                "Revisão do plano de auditoria fora do histórico do Manager fixado"
            ) from None
        return ROOT, PUBLIC_MANAGER
    origin = grant["source"]["repository"]
    reader = consumer_reader(api, policy, origin)
    ancestor = reader.get(
        f"repos/{origin}/compare/{spec['revision']}...{grant['source']['commit']}"
    )
    if ancestor["merge_base_commit"]["sha"] != spec["revision"]:
        raise Invalid("Revisão do plano fora do histórico aprovado")
    return Path(os.environ["PGMANAGER_SOURCE_ROOT"]) / origin, None


def verify_dev(catalog, spec, repository, project, artifact_repository):
    if spec["environment"] == "dev":
        return
    binding = catalog.get("bindings", spec["dev_binding"])
    instance = catalog.get("instances", binding["instance"])
    consumer = catalog.get("projects", binding["project"])
    target = catalog.get("bindings", spec["binding"])
    database = catalog.get("databases", binding["database"])
    schema = catalog.get("schemas", binding["schema"])
    if (
        binding["manager"] != "sqitch"
        or instance["environment"] != "dev"
        or consumer["repository"] != repository
        or schema["name"] != spec["schema"]
        or catalog.binding_schema_names(binding) != release_schema_names(spec)
        or binding.get("managed_plan") != target.get("managed_plan")
    ):
        raise Blocked("Binding DEV fora do âmbito da promoção")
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
        or proof["instance"] != instance["id"]
        or payload["instance"] != instance["id"]
        or proof.get("binding") != binding["id"]
        or proof.get("database") != database["name"]
        or proof.get("schema") != schema["name"]
        or sorted(proof.get("additional_schemas", [])) != sorted(spec.get("additional_schemas", []))
        or proof["source_repository"] != repository
        or proof.get("artifact_repository") != artifact_repository
        or proof["source_commit"] != spec["revision"]
        or proof["release_tag"] != spec["tag"]
        or proof["plan_dir"] != spec["plan_dir"]
    ):
        raise Blocked("Recibo DEV fora do âmbito da promoção")


def deploy_release(api, policy, snapshot_sha, sha, verify_authority):
    grant, guard = approved_job(api, policy, snapshot_sha, sha, "sql-release", verify_authority)
    spec = grant["request"]["spec"]
    origin = grant["source"]["repository"]
    catalog = Catalog(read(private_input("PGMANAGER_CATALOG_FILE"), max_bytes=4 * 1024 * 1024))
    instance, role = scope(catalog, grant)
    source, artifact_repository = artifact_source(
        api, policy, grant, catalog.get("bindings", spec["binding"])
    )
    verify_dev(catalog, spec, origin, grant["request"]["project"], artifact_repository)

    service_file = private_input("PGSERVICEFILE")
    receipt_key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
    dossier = Path(os.environ["PGMANAGER_RELEASE_STATE"])
    private_dir(dossier)
    preflight_key(receipt_key)

    # O serviço com o mesmo identificador do binding usa a role de deployment.
    # A identidade é confirmada em PRE e POST antes da emissão de recibo.
    service = spec["binding"]
    dbname = spec["database"]
    guard()
    with connection(service, dbname) as db:
        preflight(db, instance, role, spec)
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
                **({"artifact_repository": artifact_repository} if artifact_repository else {}),
                "release_tag": spec["tag"],
                "plan_dir": spec["plan_dir"],
                "binding": spec["binding"],
                "database": dbname,
                "schema": spec["schema"],
                **(
                    {"additional_schemas": sorted(spec["additional_schemas"])}
                    if "additional_schemas" in spec
                    else {}
                ),
            },
            "run": os.environ["GITHUB_RUN_ID"],
        },
    )
    atomic_json(dossier / f"{sha}.{digest(receipt)}.json", receipt)
    report(api, policy, grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}, receipt)
    return 0
