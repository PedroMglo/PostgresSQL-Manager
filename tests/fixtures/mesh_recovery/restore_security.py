"""Exercise the Manager's encrypted restore and its security proof in isolated fixtures."""

import json
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from postgres_manager.adapters import docker as adapter  # noqa: E402
from postgres_manager.operations import backup, recovery  # noqa: E402

DATABASES = ("proof_core", "proof_checkpoint")
DOCKER = ["docker", "--context", "default"]


def sql(container, database, text):
    return adapter.docker(
        "exec",
        "-i",
        container,
        "psql",
        "-X",
        "-qAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "postgres",
        "-d",
        database,
        data=text.encode(),
    )


def seed_source(container):
    for _ in range(25):
        if not subprocess.run(
            DOCKER + ["exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
            capture_output=True,
            check=False,
            timeout=5,
        ).returncode:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("The disposable source did not start")

    sql(
        container,
        "postgres",
        """
        CREATE ROLE fixture_restore_owner NOLOGIN;
        CREATE ROLE fixture_restore_reader LOGIN;
        CREATE ROLE fixture_restore_operator LOGIN;
        GRANT fixture_restore_reader TO fixture_restore_operator WITH ADMIN OPTION;
        CREATE DATABASE proof_core OWNER fixture_restore_owner;
        CREATE DATABASE proof_checkpoint OWNER fixture_restore_owner;
        REVOKE ALL ON DATABASE proof_core, proof_checkpoint FROM PUBLIC;
        GRANT CONNECT ON DATABASE proof_core, proof_checkpoint TO fixture_restore_reader;
        ALTER ROLE fixture_restore_reader IN DATABASE proof_core SET statement_timeout = '4s';
    """,
    )
    for database in DATABASES:
        sql(
            container,
            database,
            """
            CREATE EXTENSION btree_gist;
            CREATE SCHEMA mesh_proof AUTHORIZATION fixture_restore_owner;
            SET ROLE fixture_restore_owner;
            CREATE TABLE mesh_proof.history (id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, label text NOT NULL);
            INSERT INTO mesh_proof.history (label) VALUES ('synthetic'), ('committed');
            ALTER TABLE mesh_proof.history ENABLE ROW LEVEL SECURITY;
            CREATE POLICY evidence ON mesh_proof.history TO fixture_restore_reader USING (id = 1);
            GRANT USAGE ON SCHEMA mesh_proof TO fixture_restore_reader;
            GRANT SELECT (id) ON mesh_proof.history TO fixture_restore_reader;
            ALTER DEFAULT PRIVILEGES IN SCHEMA mesh_proof GRANT SELECT ON TABLES TO fixture_restore_reader;
            CREATE VIEW mesh_proof.current_v1 AS SELECT id FROM mesh_proof.history;
            SELECT lo_from_bytea(42001, decode(repeat('00ffab', 4096), 'hex'));
            SELECT lo_from_bytea(42002, ''::bytea);
            GRANT SELECT ON LARGE OBJECT 42001 TO fixture_restore_reader;
        """,
        )


def capture_archive(source, state, image_id):
    capture = state / "capture"
    capture.mkdir()
    (capture / "globals.sql").write_bytes(
        adapter.docker("exec", source, "pg_dumpall", "-U", "postgres", "--globals-only")
    )
    inventory = []
    for index, database in enumerate(DATABASES):
        name = f"db-{index:03}.dump"
        (capture / name).write_bytes(
            adapter.docker("exec", source, "pg_dump", "-U", "postgres", "-Fc", "-d", database)
        )
        inventory.append({"name": database, "file": name, "owner": "fixture_restore_owner"})
    manifest = {
        "contract": "postgres-ops.backup.v1",
        "instance": {"image_id": image_id},
        "databases": inventory,
        "files": {path.name: backup.sha256(path) for path in capture.iterdir()},
    }
    (capture / "manifest.json").write_text(json.dumps(manifest))
    tar = state / "capture.tar"
    with tarfile.open(tar, "w") as archive:
        for path in sorted(capture.iterdir()):
            archive.add(path, arcname=path.name, recursive=False)
    encrypted = state / "fixture.gpg"
    backup.init_backup()
    adapter.run(backup.gpg_args() + ["--output", str(encrypted), "--symmetric", str(tar)])
    return encrypted, capture


def check(image, state):
    source = (
        adapter.docker(
            "run",
            "--pull=never",
            "--detach",
            "--rm",
            "--network",
            "none",
            "--tmpfs",
            "/var/lib/postgresql:rw,size=256m",
            "--env",
            "POSTGRES_HOST_AUTH_METHOD=trust",
            image,
        )
        .decode()
        .strip()
    )
    try:
        seed_source(source)
        image_id = adapter.docker("image", "inspect", "--format", "{{.Id}}", image).decode().strip()
        archive, capture = capture_archive(source, state, image_id)
        system_identifier = (
            sql(source, "postgres", "SELECT system_identifier FROM pg_control_system()")
            .decode()
            .strip()
        )
        with patch.object(recovery, "docker") as start_container:
            try:
                recovery.restore_test(
                    archive, expected_source={"system_identifier": system_identifier, "major": 18}
                )
            except ValueError as error:
                assert "origem aprovada" in str(error)
            else:
                raise AssertionError("A legacy archive was accepted for a protected source")
            start_container.assert_not_called()
        print("PASS MESH-RESTORE-SCOPE-02 legacy archive still restorable, protected scope refused")
        result = recovery.restore_test(archive, retain=True)
        target = result["temporary_container"]
        try:
            assert result["status"] == "PASS" and result["global_security_comparison"] == "PASS"
            assert result["source"] is None
            assert len(result["databases"]) == len(DATABASES)
            assert all(
                db["schema_security_comparison"] == "PASS" and db["rows"] == 2
                for db in result["databases"]
            )
            assert (
                sql(
                    target,
                    "proof_core",
                    "SET ROLE fixture_restore_reader; SELECT id FROM mesh_proof.history ORDER BY id",
                ).strip()
                == b"1"
            )
            assert (
                sql(
                    target,
                    "proof_core",
                    "SELECT has_column_privilege('fixture_restore_reader', 'mesh_proof.history', 'label', 'SELECT')",
                ).strip()
                == b"f"
            )
            assert (
                sql(
                    target,
                    "proof_core",
                    "SET ROLE fixture_restore_reader; SELECT octet_length(lo_get(42001))",
                ).strip()
                == b"12288"
            )
            print(
                "MESH-RESTORE-SEC-01 PASS encrypted two-database restore, schema, ACL, RLS and role fingerprints"
            )

            sql(target, "proof_core", "GRANT SELECT ON mesh_proof.history TO PUBLIC")
            try:
                recovery.verify_restored_schema(
                    target, "postgres", "proof_core", (capture / "db-000.dump").read_bytes()
                )
            except RuntimeError as error:
                assert "ACL restaurados divergem" in str(error)
            else:
                raise AssertionError(
                    "An unauthorized grant passed the schema check with the same rows"
                )

            sql(
                target,
                "restore_admin",
                "REVOKE ADMIN OPTION FOR fixture_restore_reader FROM fixture_restore_operator",
            )
            try:
                recovery.verify_restored_globals(
                    target, "postgres", (capture / "globals.sql").read_bytes()
                )
            except RuntimeError as error:
                assert "recursos globais restaurados divergem" in str(error)
            else:
                raise AssertionError("A changed role grant passed the global security check")
            print(
                "MESH-RESTORE-SEC-02 PASS altered table grant and role ADMIN OPTION refused with identical data"
            )
        finally:
            adapter.docker("rm", "-f", target)

        verify_schema = recovery.verify_restored_schema

        def change_acl_before_verification(target, owner, database, dump, **kwargs):
            if database == "proof_core":
                sql(target, database, "GRANT SELECT ON mesh_proof.history TO PUBLIC")
            return verify_schema(target, owner, database, dump, **kwargs)

        with patch.object(recovery, "verify_restored_schema", change_acl_before_verification):
            try:
                recovery.restore_test(archive)
            except RuntimeError as error:
                assert "ACL restaurados divergem" in str(error)
            else:
                raise AssertionError("An altered ACL passed comparison with the schema-only replay")
        print("PASS MESH-RESTORE-SEC-04 independent schema replay rejects changed ACL")

        def verify_then_change_lo(target, owner, database, dump, **kwargs):
            method = verify_schema(target, owner, database, dump, **kwargs)
            if database == "proof_core":
                sql(target, database, "SELECT lo_put(42001, 0, decode('98', 'hex'))")
            return method

        with patch.object(recovery, "verify_restored_schema", verify_then_change_lo):
            try:
                recovery.restore_test(archive)
            except RuntimeError as error:
                assert "Conteúdo restaurado difere" in str(error)
            else:
                raise AssertionError("Changed large-object bytes passed with the same table rows")
        print(
            "PASS MESH-RESTORE-LO-01 restored binary object and column-independent data comparison"
        )

        verify_globals = recovery.verify_restored_globals

        def verify_then_touch_archive(*args):
            verify_globals(*args)
            archive.touch()

        with patch.object(recovery, "verify_restored_globals", verify_then_touch_archive):
            try:
                recovery.restore_test(archive)
            except ValueError as error:
                assert "mudou durante o ensaio" in str(error)
            else:
                raise AssertionError("A replaced archive reference produced a new verified receipt")
        print(
            "MESH-RESTORE-SEC-03 PASS archive changed during verification cannot produce a receipt"
        )
    finally:
        adapter.docker("stop", "-t", "2", source)


if __name__ == "__main__":
    os.umask(0o077)
    with TemporaryDirectory(prefix="mesh-restore-security.") as directory:
        state = Path(directory)
        with (
            patch.object(adapter, "DOCKER", DOCKER),
            patch.object(adapter, "STATE", state),
            patch.object(backup, "STATE", state),
            patch.object(recovery, "STATE", state),
        ):
            check(sys.argv[1], state)
