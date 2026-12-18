import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import psycopg
from psycopg.errors import ForeignKeyViolation

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "src"), str(root)]
from scripts.pgmanager.contracts import digest, read  # noqa: E402
from scripts.pgmanager.postgres import Postgres  # noqa: E402
from scripts.pgmanager.reconcile import reconcile  # noqa: E402

from postgres_manager.catalog import Catalog  # noqa: E402
from postgres_manager.catalog.adoption import adoption_rows  # noqa: E402
from postgres_manager.catalog.provisioning import (  # noqa: E402
    authorize_provisioning,
    catalog_scope,
    provisioning_requests,
)
from postgres_manager.catalog.reconcile import collect, plan  # noqa: E402

image = "pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782"
names = []
value = read(root / "templates/catalog.example.json")


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=30).strip()


def start(instance):
    name = "pgcatalog-smoke-" + uuid.uuid4().hex[:12]
    docker(
        "run",
        "-d",
        "--name",
        name,
        "-p",
        "127.0.0.1::5432",
        "--tmpfs",
        "/var/lib/postgresql:rw,size=1g",
        "-e",
        "POSTGRES_HOST_AUTH_METHOD=trust",
        image,
    )
    names.append(name)
    port = docker("port", name, "5432/tcp").rsplit(":", 1)[1]
    dsn = f"host=127.0.0.1 port={port} user=postgres dbname=postgres connect_timeout=2"
    for _ in range(45):
        try:
            db = psycopg.connect(dsn, autocommit=True)
            break
        except psycopg.OperationalError:
            time.sleep(0.3)
    else:
        raise RuntimeError("Ephemeral instance did not start")
    with db:
        instance["system_identifier"] = str(
            db.execute("SELECT system_identifier FROM pg_control_system()").fetchone()[0]
        )
        db.execute("CREATE ROLE example__owner")
        db.execute("CREATE ROLE example__deploy LOGIN")
        db.execute("CREATE DATABASE example__app OWNER example__owner")
    with psycopg.connect(dsn, dbname="example__app", autocommit=True) as db:
        db.execute("CREATE SCHEMA fixture AUTHORIZATION example__deploy")
        db.execute("CREATE SCHEMA raw AUTHORIZATION example__owner")
    return port


def check_local_foreign_key(desired, instance, policy, approvals, postgres):
    service = instance["id"]
    env = instance["environment"]
    entry = {
        "id": f"{env}-receipt-fk",
        "instance": service,
        "project": f"model-{env}",
        "classification": "manager",
        "database": f"{env}-platform",
        "schema": f"{env}-structured",
        "table": "fixture_emission",
        "name": "fixture_emission_receipt_fk",
        "columns": ["receipt_id"],
        "referenced_schema": f"{env}-models",
        "referenced_table": "fixture_receipt",
        "referenced_columns": ["id"],
    }
    catalog = Catalog(desired | {"foreign_keys": [entry]})
    for wrong_target in (f"{env}-confidential", "prd-models" if env == "dev" else "dev-models"):
        try:
            Catalog(desired | {"foreign_keys": [entry | {"referenced_schema": wrong_target}]})
        except ValueError:
            pass
        else:
            raise AssertionError("Cross-database or cross-environment FK was admitted")
    items = provisioning_requests(catalog, entry["project"], service)
    request_sha = next(sha for sha in items if sha not in approvals)
    request = items[request_sha]
    decisions = approvals | {
        request_sha: {"request": request, "source": {"repository": "example/home-model"}}
    }
    assert (
        authorize_provisioning(catalog, policy, decisions, instance["system_identifier"])
        == "postgres"
    )
    blocked = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
    assert blocked[request_sha]["status"] == "BLOCKED", blocked[request_sha]

    with psycopg.connect(service=service, dbname="fixture_home_platform", autocommit=True) as db:
        db.execute("CREATE TABLE models.fixture_receipt (id uuid PRIMARY KEY)")
        db.execute("ALTER TABLE models.fixture_receipt OWNER TO fixture_home_dbt")
        db.execute("CREATE TABLE structured.fixture_emission ()")
        db.execute("ALTER TABLE structured.fixture_emission OWNER TO fixture_home_sql")
        waiting_columns = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert waiting_columns[request_sha]["status"] == "BLOCKED", waiting_columns[request_sha]
        db.execute("ALTER TABLE structured.fixture_emission ADD COLUMN receipt_id uuid NOT NULL")
        db.execute(
            "INSERT INTO models.fixture_receipt VALUES ('00000000-0000-0000-0000-000000000001')"
        )
        assert db.execute("""
            SELECT NOT has_table_privilege('fixture_home_sql', 'models.fixture_receipt', 'REFERENCES')
            AND NOT has_any_column_privilege('fixture_home_sql', 'models.fixture_receipt', 'REFERENCES')
        """).fetchone() == (True,)
        db.execute(
            "INSERT INTO structured.fixture_emission VALUES ('00000000-0000-0000-0000-000000000002')"
        )
        failed = reconcile(postgres, decisions, {}, lambda: None, policy=policy)[request_sha]
        assert failed["status"] == "FAILED" and failed["sqlstate"] == "23503", failed
        assert db.execute(
            "SELECT count(*) FROM pg_constraint WHERE conname='fixture_emission_receipt_fk'"
        ).fetchone() == (0,)
        db.execute("DELETE FROM structured.fixture_emission")
        first = reconcile(postgres, decisions, {}, lambda: None, policy=policy)[request_sha]
        replay = reconcile(postgres, decisions, {}, lambda: None, policy=policy)[request_sha]
        assert (
            first["status"] == replay["status"] == "VERIFIED"
            and first["changed"]
            and not replay["changed"]
        )
        assert replay["oid"] == first["oid"]
        db.execute("SET ROLE fixture_home_sql")
        db.execute(
            "INSERT INTO structured.fixture_emission VALUES ('00000000-0000-0000-0000-000000000001')"
        )
        try:
            db.execute(
                "INSERT INTO structured.fixture_emission VALUES ('00000000-0000-0000-0000-000000000002')"
            )
        except ForeignKeyViolation:
            pass
        else:
            raise AssertionError("Writer admitted a reference to a missing receipt")
        db.execute("RESET ROLE")
        observed = plan(catalog, service, collect(catalog, service, service), {})["resources"]
        assert (
            next(row for row in observed if row["resource"]["id"] == entry["id"])["status"]
            == "in_sync"
        )
        db.execute(
            "ALTER TABLE structured.fixture_emission DROP CONSTRAINT fixture_emission_receipt_fk"
        )
        db.execute("""
            ALTER TABLE structured.fixture_emission ADD CONSTRAINT fixture_emission_receipt_fk
            FOREIGN KEY (receipt_id) REFERENCES models.fixture_receipt (id) ON DELETE CASCADE
        """)
        drift = reconcile(postgres, decisions, {}, lambda: None, policy=policy)[request_sha]
        assert drift["status"] == "DRIFT", drift
        observed = plan(catalog, service, collect(catalog, service, service), {})["resources"]
        assert (
            next(row for row in observed if row["resource"]["id"] == entry["id"])["status"]
            == "drift"
        )
    print(
        f"MESH-FK-01 {env} PASS local FK without writer grant, unavailable-table gate, orphan rollback, replay and drift"
    )


def check_catalog_reader(desired, instance, policy, approvals, postgres):
    service, env = instance["id"], instance["environment"]
    project = f"model-{env}"
    entry = {
        "id": f"{env}-receipt-reader",
        "instance": service,
        "project": project,
        "classification": "manager",
        "database": f"{env}-platform",
        "schema": f"{env}-models",
        "table": "fixture_audit_receipt",
        "role": f"{env}-sql",
        "privilege": "SELECT",
    }
    for change in ({"privilege": "CREATE"}, {"schema": f"{env}-confidential"}):
        try:
            Catalog(desired | {"grants": desired["grants"] + [entry | change]})
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid relation grant admitted")
    catalog = Catalog(desired | {"grants": desired["grants"] + [entry]})
    items = provisioning_requests(catalog, project, service)
    sha = next(sha for sha in items if sha not in approvals)
    spec = items[sha]["spec"]
    assert spec == {
        "target": "table",
        "database": "fixture_home_platform",
        "schema": "models",
        "name": "fixture_audit_receipt",
        "grantee": "fixture_home_sql",
        "privilege": "SELECT",
    }
    decisions = approvals | {
        sha: {"request": items[sha], "source": {"repository": "example/home-model"}}
    }
    assert (
        authorize_provisioning(catalog, policy, decisions, instance["system_identifier"])
        == "postgres"
    )
    assert (
        reconcile(postgres, decisions, {}, lambda: None, policy=policy)[sha]["status"] == "BLOCKED"
    )

    def status():
        rows = plan(catalog, service, collect(catalog, service, service), {})["resources"]
        return next(row for row in rows if row["resource"]["id"] == entry["id"])["status"]

    assert status() == "missing"
    with psycopg.connect(service=service, dbname=spec["database"], autocommit=True) as db:
        db.execute("CREATE TABLE models.fixture_audit_receipt (id uuid PRIMARY KEY)")
        db.execute("ALTER TABLE models.fixture_audit_receipt OWNER TO fixture_home_dbt")
        db.execute("CREATE TABLE models.fixture_audit_private (id uuid PRIMARY KEY)")
        first = reconcile(postgres, decisions, {}, lambda: None, policy=policy)[sha]
        replay = reconcile(postgres, decisions, {}, lambda: None, policy=policy)[sha]
        assert first["status"] == replay["status"] == "VERIFIED"
        assert first["changed"] and not replay["changed"]
        assert status() == "in_sync"
        assert db.execute("""
            SELECT has_table_privilege('fixture_home_sql', 'models.fixture_audit_receipt', 'SELECT')
               AND NOT has_table_privilege('fixture_home_sql', 'models.fixture_audit_receipt', 'SELECT WITH GRANT OPTION')
               AND NOT has_table_privilege('fixture_home_sql', 'models.fixture_audit_receipt', 'REFERENCES')
               AND NOT has_table_privilege('fixture_home_sql', 'models.fixture_audit_private', 'SELECT')
        """).fetchone() == (True,)
        db.execute("REVOKE SELECT ON models.fixture_audit_receipt FROM fixture_home_sql")
        assert status() == "drift"
        assert (
            reconcile(postgres, decisions, {}, lambda: None, policy=policy)[sha]["status"]
            == "DRIFT"
        )
    print(f"MESH-ACL-01 {env} PASS exact catalogue SELECT, missing-resource gate, replay and drift")


def check_catalog_publication(desired, instance, policy, approvals, postgres):
    service, env = instance["id"], instance["environment"]
    project = f"model-{env}"
    scope = {
        "instance": service,
        "project": project,
        "classification": "manager",
        "database": f"{env}-platform",
        "schema": f"{env}-models",
    }
    reader = scope | {
        "id": f"{env}-projection-reader",
        "view": "fixture_publication_v1",
        "role": f"{env}-reader",
        "privilege": "SELECT",
    }
    writer = scope | {
        "id": f"{env}-receipt-insert",
        "table": "fixture_append_receipt",
        "role": f"{env}-sql",
        "privilege": "INSERT",
    }
    usage = scope | {"id": f"{env}-receipt-usage", "role": f"{env}-sql", "privilege": "USAGE"}
    for invalid in (reader | {"privilege": "INSERT"}, reader | {"table": "fixture_private"}):
        try:
            Catalog(desired | {"grants": desired["grants"] + [invalid]})
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid publication ACL admitted")
    catalog = Catalog(desired | {"grants": desired["grants"] + [reader, writer, usage]})
    items = provisioning_requests(catalog, project, service)
    additions = items.keys() - approvals.keys()
    decisions = approvals | {
        sha: {"request": items[sha], "source": {"repository": "example/home-model"}}
        for sha in additions
    }
    assert (
        authorize_provisioning(catalog, policy, decisions, instance["system_identifier"])
        == "postgres"
    )
    view = next(sha for sha in additions if items[sha]["spec"]["target"] == "view")
    append = next(sha for sha in additions if items[sha]["spec"]["target"] == "table")
    with psycopg.connect(service=service, dbname="fixture_home_platform", autocommit=True) as db:
        db.execute("CREATE TABLE models.fixture_publication_v1 (id integer PRIMARY KEY)")
        db.execute(
            "CREATE TABLE models.fixture_append_receipt (id integer PRIMARY KEY, hidden text)"
        )
        db.execute("ALTER TABLE models.fixture_append_receipt OWNER TO fixture_home_dbt")
        db.execute("GRANT SELECT (hidden) ON models.fixture_append_receipt TO PUBLIC")
        blocked = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert blocked[view]["status"] == "BLOCKED", blocked[view]
        assert blocked[append]["status"] == "BLOCKED", blocked[append]
        assert not db.execute(
            "SELECT has_table_privilege('fixture_home_sql', 'models.fixture_append_receipt', 'INSERT')"
        ).fetchone()[0]
        db.execute("REVOKE SELECT (hidden) ON models.fixture_append_receipt FROM PUBLIC")
        db.execute("DROP TABLE models.fixture_publication_v1")
        db.execute(
            "CREATE VIEW models.fixture_publication_v1 AS SELECT id FROM models.fixture_append_receipt"
        )
        db.execute("ALTER VIEW models.fixture_publication_v1 OWNER TO fixture_home_dbt")
        first = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert first[view]["status"] == "VERIFIED" and first[view]["changed"]
        assert first[append]["status"] == "VERIFIED" and first[append]["changed"]
        replay = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert all(
            replay[sha]["status"] == "VERIFIED" and not replay[sha]["changed"] for sha in additions
        )

        db.execute("GRANT SELECT ON models.fixture_publication_v1 TO PUBLIC")
        public_view = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert public_view[view]["status"] == "BLOCKED", public_view[view]
        assert not public_view[view].get("changed", False)
        db.execute("REVOKE SELECT ON models.fixture_publication_v1 FROM PUBLIC")
        restored = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert restored[view]["status"] == "VERIFIED" and not restored[view]["changed"]
        db.execute("SET ROLE fixture_home_sql")
        db.execute("INSERT INTO models.fixture_append_receipt VALUES (1, 'synthetic')")
        try:
            db.execute("UPDATE models.fixture_append_receipt SET hidden = 'forbidden'")
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError("Receipt writer could update existing rows")
        db.execute("RESET ROLE")
        db.execute("SET ROLE fixture_home_reader")
        assert db.execute("SELECT id FROM models.fixture_publication_v1").fetchall() == [(1,)]
        try:
            db.execute("SELECT hidden FROM models.fixture_append_receipt")
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError("Publication reader reached the private source table")
        db.execute("RESET ROLE")

        revoked = reconcile(postgres, decisions, {view: {}}, lambda: None, policy=policy)
        assert revoked[view]["status"] == "REVOKED", revoked[view]
        assert db.execute("""
            SELECT NOT has_table_privilege('fixture_home_reader', 'models.fixture_publication_v1', 'SELECT')
               AND has_table_privilege('fixture_home_sql', 'models.fixture_append_receipt', 'INSERT')
        """).fetchone() == (True,)

        db.execute("GRANT SELECT (hidden) ON models.fixture_append_receipt TO PUBLIC")
        withdrawn = reconcile(
            postgres, decisions, {view: {}, append: {}}, lambda: None, policy=policy
        )
        assert withdrawn[append]["status"] == "REVOKED", withdrawn[append]
        assert db.execute("""
            SELECT NOT has_table_privilege('fixture_home_sql', 'models.fixture_append_receipt', 'INSERT')
               AND has_column_privilege('fixture_home_sql', 'models.fixture_append_receipt', 'hidden', 'SELECT')
        """).fetchone() == (True,)
        db.execute("REVOKE SELECT (hidden) ON models.fixture_append_receipt FROM PUBLIC")
        print(
            f"MESH-ACL-PUBLIC-01 {env} PASS public column and view grants rejected; "
            "clean replay and independent withdrawal verified"
        )
    print(
        f"MESH-ACL-02 {env} PASS append-only runtime receipt, read-only view, wrong relation type and revocation"
    )


def check_catalog_exact_grants(desired, instance, policy, approvals, postgres):
    service, env = instance["id"], instance["environment"]
    project = f"model-{env}"
    scope = {
        "instance": service,
        "project": project,
        "classification": "manager",
        "database": f"{env}-platform",
        "schema": f"{env}-models",
        "role": f"{env}-raw",
    }
    column = scope | {
        "id": f"{env}-exact-receipt-id",
        "table": "fixture_exact_receipt",
        "column": "id",
        "privilege": "SELECT",
    }
    update = column | {
        "id": f"{env}-exact-receipt-hidden-update",
        "column": "hidden",
        "privilege": "UPDATE",
    }
    insert = scope | {
        "id": f"{env}-exact-receipt-insert",
        "table": "fixture_exact_receipt",
        "privilege": "INSERT",
    }
    function = scope | {
        "id": f"{env}-exact-function",
        "function": "fixture_receipt_status",
        "argument_types": ["text", "int8"],
        "privilege": "EXECUTE",
    }
    usage = scope | {"id": f"{env}-exact-schema-usage", "privilege": "USAGE"}
    for invalid in (
        function | {"argument_types": ["public.text"]},
        function | {"privilege": "SELECT"},
        column | {"privilege": "INSERT"},
    ):
        try:
            Catalog(desired | {"grants": desired["grants"] + [invalid]})
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid column privilege or function signature admitted")
    catalog = Catalog(
        desired | {"grants": desired["grants"] + [usage, insert, column, function, update]}
    )
    items = provisioning_requests(catalog, project, service)
    additions = items.keys() - approvals.keys()
    decisions = approvals | {
        sha: {"request": items[sha], "source": {"repository": "example/home-model"}}
        for sha in additions
    }
    assert (
        authorize_provisioning(catalog, policy, decisions, instance["system_identifier"])
        == "postgres"
    )
    update_key = next(sha for sha in additions if items[sha]["spec"]["privilege"] == "UPDATE")
    by_target = {items[sha]["spec"]["target"]: sha for sha in additions if sha != update_key}
    with psycopg.connect(service=service, dbname="fixture_home_platform", autocommit=True) as db:
        db.execute("CREATE TABLE models.fixture_exact_receipt (hidden text)")
        db.execute("ALTER TABLE models.fixture_exact_receipt OWNER TO fixture_home_dbt")
        db.execute(
            "CREATE FUNCTION models.fixture_receipt_status(text, bigint) RETURNS int LANGUAGE sql AS 'SELECT 203'"
        )
        db.execute(
            "CREATE FUNCTION models.fixture_receipt_status(bigint, text) RETURNS int LANGUAGE sql AS 'SELECT 204'"
        )
        db.execute(
            "ALTER FUNCTION models.fixture_receipt_status(text, bigint) OWNER TO fixture_home_dbt"
        )
        db.execute(
            "ALTER FUNCTION models.fixture_receipt_status(bigint, text) OWNER TO fixture_home_dbt"
        )
        db.execute(
            "REVOKE EXECUTE ON FUNCTION models.fixture_receipt_status(bigint, text) FROM PUBLIC"
        )
        blocked = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert blocked[by_target["function"]]["status"] == "BLOCKED"
        assert blocked[by_target["column"]]["status"] == "BLOCKED"
        db.execute("ALTER TABLE models.fixture_exact_receipt ADD COLUMN id bigint PRIMARY KEY")
        db.execute(
            "REVOKE EXECUTE ON FUNCTION models.fixture_receipt_status(text, bigint) FROM PUBLIC"
        )
        db.execute("GRANT SELECT ON models.fixture_exact_receipt TO fixture_home_raw")
        broad = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert broad[by_target["column"]]["status"] == "BLOCKED"
        assert broad[by_target["function"]]["status"] == "VERIFIED"
        db.execute("REVOKE SELECT ON models.fixture_exact_receipt FROM fixture_home_raw")
        first = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert (
            first[by_target["column"]]["status"] == "VERIFIED"
            and first[by_target["column"]]["changed"]
        )
        replay = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert all(
            replay[sha]["status"] == "VERIFIED" and not replay[sha]["changed"] for sha in additions
        ), {target: replay[sha] for target, sha in by_target.items()}
        db.execute("SET ROLE fixture_home_raw")
        db.execute(
            "INSERT INTO models.fixture_exact_receipt (id, hidden) VALUES (1, 'synthetic') ON CONFLICT (id) DO NOTHING"
        )
        assert db.execute("SELECT id FROM models.fixture_exact_receipt").fetchall() == [(1,)]
        assert (
            db.execute("UPDATE models.fixture_exact_receipt SET hidden = 'revised'").rowcount == 1
        )
        assert db.execute(
            "SELECT models.fixture_receipt_status('synthetic',1::bigint)"
        ).fetchone() == (203,)
        for denied in (
            "SELECT hidden FROM models.fixture_exact_receipt",
            "UPDATE models.fixture_exact_receipt SET id = 2",
            "SELECT models.fixture_receipt_status(1::bigint,'synthetic')",
        ):
            try:
                db.execute(denied)
            except psycopg.errors.InsufficientPrivilege:
                pass
            else:
                raise AssertionError("Role reached an unapproved column or overload")
        db.execute("RESET ROLE")
        db.execute("GRANT UPDATE ON models.fixture_exact_receipt TO fixture_home_raw")
        broad_write = reconcile(postgres, decisions, {}, lambda: None, policy=policy)
        assert broad_write[update_key]["status"] == "BLOCKED", broad_write[update_key]
        withdrawals = {by_target["function"]: {}, by_target["column"]: {}, update_key: {}}
        drift = reconcile(postgres, decisions, withdrawals, lambda: None, policy=policy)
        assert drift[update_key]["status"] == "DRIFT", drift[update_key]
        db.execute("REVOKE UPDATE ON models.fixture_exact_receipt FROM fixture_home_raw")
        retired = reconcile(postgres, decisions, withdrawals, lambda: None, policy=policy)
        assert retired[update_key]["status"] == "REVOKED", retired[update_key]
        assert retired[by_target["column"]]["status"] == "REVOKED"
        assert retired[by_target["function"]]["status"] == "REVOKED"
        assert db.execute("""
            SELECT NOT has_column_privilege('fixture_home_raw', 'models.fixture_exact_receipt', 'id', 'SELECT')
               AND NOT has_function_privilege('fixture_home_raw', 'models.fixture_receipt_status(text,bigint)', 'EXECUTE')
               AND has_table_privilege('fixture_home_raw', 'models.fixture_exact_receipt', 'INSERT')
        """).fetchone() == (True,)
    print(
        f"MESH-ACL-03 {env} PASS column-only idempotent audit and exact function overload, default-deny and revocation"
    )


def check_new_catalog():
    desired = read(root / "templates/domains.catalog.example.json")
    for instance, original in zip(desired["instances"], value["instances"], strict=True):
        instance["system_identifier"] = original["system_identifier"]
        service_path = Path(os.environ["PGSERVICEFILE"])
        with service_path.open("a") as service:
            database_port = port_by_id[original["id"]]
            service.write(
                f"[{instance['id']}]\nhost=127.0.0.1\nport={database_port}\nuser=postgres\ndbname=postgres\n"
            )
    catalog = Catalog(desired)
    for instance in desired["instances"]:
        service = instance["id"]
        environment = instance["environment"]
        missing = plan(catalog, service, collect(catalog, service, service), {})["resources"]
        assert {row["status"] for row in missing} == {"external", "missing"}
        items = provisioning_requests(catalog, f"model-{environment}", service)
        if environment == "dev":
            with psycopg.connect(service=service, autocommit=True) as db:
                db.execute("CREATE ROLE fixture_home_owner")
            collisions = plan(catalog, service, collect(catalog, service, service), {})["resources"]
            assert [r["resource"]["id"] for r in collisions if r["status"] == "collision"] == [
                "dev-owner"
            ]
            with psycopg.connect(service=service, autocommit=True) as db:
                db.execute("DROP ROLE fixture_home_owner")
        policy = {
            "instance": service,
            "environment": environment,
            "projects": {
                "homemodel": {
                    "repository": "example/home-model",
                    "branch": "main",
                    "catalog_scope": catalog_scope(catalog, f"model-{environment}", service),
                }
            },
        }
        approvals = {
            sha: {"request": request, "source": {"repository": "example/home-model"}}
            for sha, request in items.items()
        }
        assert (
            authorize_provisioning(catalog, policy, approvals, instance["system_identifier"])
            == "postgres"
        )
        postgres = Postgres(
            f"service={service}", instance["system_identifier"], expected_role="postgres"
        )
        try:
            first = reconcile(postgres, approvals, {}, lambda: None, policy=policy)
            assert all(state["status"] == "VERIFIED" for state in first.values()), first
            second = reconcile(postgres, approvals, {}, lambda: None, policy=policy)
            assert all(
                state["status"] == "VERIFIED" and not state["changed"] for state in second.values()
            ), second
            check_local_foreign_key(desired, instance, policy, approvals, postgres)
            check_catalog_reader(desired, instance, policy, approvals, postgres)
            check_catalog_publication(desired, instance, policy, approvals, postgres)
            check_catalog_exact_grants(desired, instance, policy, approvals, postgres)
        finally:
            postgres.close()
        rows = plan(catalog, service, collect(catalog, service, service), {})["resources"]
        assert {row["status"] for row in rows} == {"external", "in_sync"}, rows
        with psycopg.connect(service=service, autocommit=True) as db:
            assert db.execute(
                "SELECT NOT has_database_privilege('fixture_home_serve', 'fixture_home_restricted', 'CONNECT')"
            ).fetchone() == (True,)
            db.execute("ALTER ROLE fixture_home_documents CONNECTION LIMIT 14")
        rows = plan(catalog, service, collect(catalog, service, service), {})["resources"]
        assert [row["resource"]["id"] for row in rows if row["status"] == "drift"] == [
            f"{environment}-documents"
        ]
    print(
        "PASS: new catalog on DEV/PRD, collision, ownership, direct/default ACL, repeat and drift"
    )


try:
    with tempfile.TemporaryDirectory() as area:
        cfg = Path(area) / "pg_service.conf"
        port_by_id = {instance["id"]: start(instance) for instance in value["instances"]}
        cfg.write_text(
            "".join(
                f"[{instance['id']}]\nhost=127.0.0.1\nport={port_by_id[instance['id']]}\nuser=postgres\ndbname=postgres\n"
                for instance in value["instances"]
            )
        )
        cfg.chmod(0o600)
        os.environ["PGSERVICEFILE"] = str(cfg)
        catalog = Catalog(value)
        reports = {}
        for instance in catalog.items["instances"]:
            observed = collect(catalog, instance, instance)
            reports[instance] = plan(catalog, instance, observed, {})
            assert any(
                row["status"] == "adoption_required" for row in reports[instance]["resources"]
            )
        assert reports["test-dev"]["observed_sha256"] != reports["test-prd"]["observed_sha256"]
        try:
            collect(catalog, "test-dev", "test-prd")
        except ValueError:
            pass
        else:
            raise RuntimeError("Wrong instance was accepted")
        observed = collect(catalog, "test-dev", "test-dev")
        grant = {
            "request": {
                "spec": {
                    "instance": "test-dev",
                    "environment": "dev",
                    "catalog_sha256": digest(catalog.value),
                    "observed_sha256": digest(observed),
                    "resources": [{"kind": "database", "id": "dev-app"}],
                }
            },
            "source": {"repository": "example/consumer"},
        }
        recorded = adoption_rows(catalog, grant, observed, {})
        assert adoption_rows(catalog, grant, observed, recorded) == recorded
        assert any(
            row["status"] == "in_sync" and row["resource"]["id"] == "dev-app"
            for row in plan(catalog, "test-dev", observed, recorded)["resources"]
        )
        with psycopg.connect(service="test-dev", autocommit=True) as db:
            db.execute("ALTER DATABASE example__app OWNER TO postgres")
        new = collect(catalog, "test-dev", "test-dev")
        assert any(
            row["status"] == "drift" and row["resource"]["id"] == "dev-app"
            for row in plan(catalog, "test-dev", new, recorded)["resources"]
        )
        print(
            "PASS: DEV/PRD, wrong instance rejected, explicit read-only adoption, idempotency, ownership drift"
        )
        check_new_catalog()
finally:
    for name in names:
        docker("rm", "-f", name)
