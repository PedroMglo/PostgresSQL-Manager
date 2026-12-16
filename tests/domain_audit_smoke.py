"""Verify the bundled audit release in the two disposable Sqitch clusters."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import psycopg

from postgres_manager.adapters.sqitch import run

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "deployments/domain-audit"


def deploy(directory, database, environment):
    bundle = directory / f"audit-{environment}"
    shutil.copytree(PLAN, bundle)
    service_file = Path(os.environ["PGSERVICEFILE"])
    service = f"{environment}-audit"
    run(bundle, "deploy", service_file, service, database, "audit_registry", "@v1")
    run(bundle, "deploy", service_file, service, database, "audit_registry", "@v1")


def test_scope(directory, database, environment):
    socket = str(directory / environment)
    other = "prd" if environment == "dev" else "dev"
    with psycopg.connect(host=socket, user="postgres", dbname=database, autocommit=True) as db:
        db.execute(
            "INSERT INTO audit.environment_binding (environment) VALUES (%s)",
            (environment,),
        )
        identity = db.execute("SELECT system_identifier FROM pg_control_system()").fetchone()[0]
        row = "'00000000-0000-0000-0000-000000000099', %s, 'fixture', 'audit', repeat('0',64), 'scope', -1, 1, repeat('1',40), NULL, now()"
        try:
            db.execute("INSERT INTO audit.execution VALUES (" + row + ")", (other,))
        except psycopg.errors.ForeignKeyViolation:
            pass
        else:
            raise AssertionError("An execution from the other environment was accepted")
        db.execute("SELECT pg_stat_reset()")
    return identity


def verify_populated_revert(directory, database):
    with psycopg.connect(
        host=str(directory / "dev"), user="postgres", dbname=database, autocommit=True
    ) as db:
        try:
            db.execute((PLAN / "revert/receipts.sql").read_text())
        except psycopg.errors.RaiseException as error:
            if "Preserve the operational binding" not in str(error):
                raise
            db.execute("ROLLBACK")
        else:
            raise AssertionError("Revert accepted deletion of bound audit history")


def main(directory, database):
    identities = []
    for environment in ("dev", "prd"):
        deploy(directory, database, environment)
        identities.append(test_scope(directory, database, environment))
    if identities[0] == identities[1]:
        raise AssertionError("DEV and PRD share a physical cluster")
    print("PASS AUDIT-01 Sqitch deployment, repeated release and independent environment bindings")

    subprocess.run(
        [
            "psql",
            "-X",
            "-q",
            "-h",
            str(directory / "dev"),
            "-U",
            "postgres",
            "-d",
            database,
            "-v",
            "ON_ERROR_STOP=1",
            "-f",
            ROOT / "tests/fixtures/domain_audit/integration.sql",
        ],
        check=True,
        timeout=45,
    )
    print("PASS AUDIT-02 transaction rollback, retry and deduplication")
    print("PASS AUDIT-03 quality, revision binding, no-op and independent publication timestamps")
    print("PASS AUDIT-04 audit ACL, approved inventory, negative checks and grant revocation")
    print("PASS AUDIT-05 catalog-only metadata plans without business scans")
    verify_populated_revert(directory, database)
    print("PASS AUDIT-06 protected audit history on revert")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
