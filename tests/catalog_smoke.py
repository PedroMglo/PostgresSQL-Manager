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

from postgres_manager.catalog import Catalog  # noqa: E402
from postgres_manager.catalog.adoption import adoption_rows  # noqa: E402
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


try:
    with tempfile.TemporaryDirectory() as area:
        cfg = Path(area) / "pg_service.conf"
        cfg.write_text(
            "".join(
                f"[{instance['id']}]\nhost=127.0.0.1\nport={start(instance)}\nuser=postgres\ndbname=postgres\n"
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
finally:
    for name in names:
        docker("rm", "-f", name)
