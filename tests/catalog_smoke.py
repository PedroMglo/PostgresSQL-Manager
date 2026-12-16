import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import psycopg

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
