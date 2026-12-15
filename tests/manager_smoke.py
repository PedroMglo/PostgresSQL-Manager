"""Ensaio de gestão exclusivamente em PostgreSQL Docker efémero e sintético."""

import json
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import psycopg
from manager_fixture import fixture, item

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.pgmanager.adoption import shadow  # noqa: E402
from scripts.pgmanager.contracts import digest  # noqa: E402
from scripts.pgmanager.postgres import Blocked, Postgres, one  # noqa: E402
from scripts.pgmanager.receipts import payload, sign  # noqa: E402
from scripts.pgmanager.reconcile import reconcile  # noqa: E402

IMAGE = "pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782"
NOW = datetime(2035, 1, 1, tzinfo=timezone.utc)
LATER = NOW.replace(day=3)


def docker(*args):
    return subprocess.check_output(
        ["docker", "--context", "default", *args], text=True, timeout=120
    ).strip()


def connect(dsn, database, user="postgres", password=None):
    return psycopg.connect(
        dsn,
        dbname=database,
        user=user,
        **({"password": password} if password else {}),
        autocommit=True,
        connect_timeout=3,
    )


def expect_denied(action):
    try:
        action()
    except psycopg.Error as error:
        assert error.sqlstate == "42501" or (
            isinstance(error, psycopg.OperationalError)
            and (
                "does not have CONNECT privilege" in str(error)
                or "password authentication failed" in str(error)
            )
        ), str(error)
    else:
        raise AssertionError("Operação indevida passou")


def assert_connect_receipt(request, actual_state, system_id):
    assert actual_state["status"] == "VERIFIED"
    revision = "a" * 40
    request_hash = digest(request)
    with TemporaryDirectory() as area:
        directory = Path(area)
        key = directory / "key"
        public_key = directory / "public"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public_key], check=True)
        evidence = payload(
            request_hash,
            {"request": request, "merge_commit": revision, "pr": 1, "issue": 1},
            actual_state,
            {"instance": "fixture-dev", "environment": "dev"},
            revision,
            "1",
            datetime.now(timezone.utc),
            system_identifier=system_id,
        )
        envelope = sign(key, evidence)
        receipt_path = directory / "receipt.json"
        binding_path = directory / "binding.json"
        receipt_path.write_text(json.dumps(envelope))
        binding = {
            "version": 1,
            "instance": "fixture-dev",
            "project": "demo",
            "scope": {"environment": "dev", "system_identifier_sha256": digest(system_id)},
            "request_sha256": request_hash,
            "receipt_sha256": digest(envelope),
            "resource": {
                "database": "demo__data",
                "role": "demo__writer",
                "credential_ref": "opaque",
            },
        }
        binding_path.write_text(json.dumps(binding))
        cli = Path(__file__).resolve().parents[1] / "postgresctl"
        cmd = [
            sys.executable,
            cli,
            "admin",
            "verify-receipt",
            receipt_path,
            binding_path,
            public_key,
            revision,
            "--environment",
        ]
        result = subprocess.run([*cmd, "dev"], capture_output=True, check=True, timeout=15)
        assert json.loads(result.stdout) == evidence
        assert subprocess.run([*cmd, "prd"], capture_output=True, timeout=15).returncode == 1
        binding["scope"]["system_identifier_sha256"] = digest("other")
        binding_path.write_text(json.dumps(binding))
        assert subprocess.run([*cmd, "dev"], capture_output=True, timeout=15).returncode == 1


def run(dsn):
    with connect(dsn, "postgres") as connection:
        system_id = one(connection, "SELECT system_identifier::text FROM pg_control_system()")[0]
        assert one(
            connection, "SELECT count(*) FROM pg_hba_file_rules WHERE auth_method='scram-sha-256'"
        )[0]
    try:
        Postgres(dsn, "0")
    except Blocked:
        pass
    else:
        raise AssertionError("Identidade incompatível foi aceite")
    observation = shadow(dsn, system_id, fixture(digest)["data"])
    assert not observation["match"]
    with connect(dsn, "postgres") as connection:
        assert one(connection, "SELECT to_regnamespace('manager_internal')") == (None,)
    native = Postgres(dsn, system_id)
    try:
        try:
            Postgres(dsn, system_id)
        except Blocked:
            pass
        else:
            raise AssertionError("Lock concorrente foi aceite")
        values = fixture(digest)
        approvals = {digest(v): {"request": v} for v in values.values()}
        ids = {key: digest(value) for key, value in values.items()}
        native.control.execute("GRANT USAGE ON SCHEMA manager_internal TO PUBLIC")
        try:
            native.initialize(native.control, stages=True)
        except Blocked:
            pass
        else:
            raise AssertionError("Journal com ACL pública foi aceite")
        native.control.execute("REVOKE USAGE ON SCHEMA manager_internal FROM PUBLIC")
        existing = item("database", "existing", {"name": "demo__existing", "connection_limit": 12})
        existing_sha = digest(existing)
        native.control.execute(
            "CREATE DATABASE demo__existing TEMPLATE template0 ENCODING 'UTF8' CONNECTION LIMIT 12"
        )
        native.control.execute("REVOKE ALL ON DATABASE demo__existing FROM PUBLIC")
        with connect(dsn, "demo__existing") as admin:
            admin.execute("CREATE TABLE public.kept (id int)")
            admin.execute("INSERT INTO public.kept VALUES (42)")
        proof = shadow(dsn, system_id, existing)
        assert proof["match"] and proof["adoption_sha256"]
        result = reconcile(native, {existing_sha: {"request": existing}}, {}, lambda: None, now=NOW)
        assert result[existing_sha]["status"] == "DRIFT", result
        adoption = {
            existing_sha: {"request": existing, "adoption_sha256": proof["adoption_sha256"]}
        }
        result = reconcile(native, adoption, {}, lambda: None, now=NOW)
        assert result[existing_sha]["status"] == "BLOCKED", result
        wrong = {existing_sha: adoption[existing_sha] | {"adoption_sha256": "0" * 64}}
        result = reconcile(native, wrong, {}, lambda: None, now=NOW, allow_adoption=True)
        assert result[existing_sha]["status"] == "DRIFT", result
        result = reconcile(native, adoption, {}, lambda: None, now=NOW, allow_adoption=True)
        assert result[existing_sha]["oid"] == proof["catalog_oid"], result
        result = reconcile(native, adoption, {}, lambda: None, now=NOW)
        assert (
            result[existing_sha]["status"] == "VERIFIED" and not result[existing_sha]["changed"]
        ), result
        with connect(dsn, "demo__existing") as admin:
            assert one(admin, "SELECT id FROM public.kept") == (42,)

        stage = item("database", "recovery", {"name": "demo__recovery", "connection_limit": 12})
        calls = 0

        def interrupt_after_create():
            nonlocal calls
            calls += 1
            if calls == 2:
                raise Blocked("Falha sintética depois de CREATE DATABASE")

        try:
            native.apply(digest(stage), stage, {}, guard=interrupt_after_create)
        except Blocked:
            pass
        else:
            raise AssertionError("Falha parcial não foi injetada")
        staged_name = one(
            native.control,
            "SELECT name FROM manager_internal.database_stages WHERE sha=%s",
            digest(stage),
        )[0]
        assert one(
            native.control, "SELECT datallowconn FROM pg_database WHERE datname=%s", staged_name
        ) == (False,)
        changed, oid = native.apply(digest(stage), stage, {})
        assert changed and oid and not native.apply(digest(stage), stage, {})[0]

        without_index = {
            sha: decision for sha, decision in approvals.items() if sha != ids["events_unique"]
        }
        result = reconcile(native, without_index, {}, lambda: None, now=NOW)
        assert all(state["status"] == "VERIFIED" for state in result.values()), result
        assert shadow(dsn, system_id, values["data"])["match"]

        with connect(dsn, "demo__data") as admin:
            admin.execute("INSERT INTO managed.events (id) VALUES (9),(9)")
            for role in ("demo__writer", "demo__reader", "other__writer"):
                # Custódia privada sintética via o mecanismo nativo, fora de contratos.
                admin.execute(
                    psycopg.sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                        psycopg.sql.Identifier(role), psycopg.sql.Literal("fixture-" + role)
                    )
                )
        result = reconcile(native, approvals, {}, lambda: None, now=NOW)
        assert result[ids["events_unique"]]["sqlstate"] == "23505", result
        assert result[ids["other_connect"]]["status"] == "VERIFIED"
        with connect(dsn, "demo__data") as admin:
            assert one(admin, "SELECT to_regclass('managed.events_unique')") == (None,)
            admin.execute("DELETE FROM managed.events")
        result = reconcile(native, approvals, {}, lambda: None, now=NOW)
        assert all(state["status"] == "VERIFIED" for state in result.values()), result
        result = reconcile(native, approvals, {}, lambda: None, now=NOW)
        assert not any(state.get("changed") for state in result.values()), result
        assert_connect_receipt(
            values["writer_connect"], result[ids["writer_connect"]], native.system_identifier
        )

        with connect(dsn, "postgres") as admin:
            admin.execute("GRANT pg_read_all_data TO demo__reader")
        drift = reconcile(native, approvals, {}, lambda: None, now=NOW)
        assert drift[ids["reader"]]["status"] == "DRIFT", drift
        assert drift[ids["reader_member"]]["status"] == "BLOCKED", drift
        assert drift[ids["other_connect"]]["status"] == "VERIFIED"
        with connect(dsn, "postgres") as admin:
            admin.execute("REVOKE pg_read_all_data FROM demo__reader")

        expect_denied(lambda: connect(dsn, "demo__data", "other__writer", "fixture-other__writer"))
        expect_denied(lambda: connect(dsn, "demo__data", "demo__reader", "wrong-fixture"))
        with (
            connect(dsn, "demo__data", "demo__writer", "fixture-demo__writer") as writer,
            connect(dsn, "demo__data", "demo__reader", "fixture-demo__reader") as reader,
            connect(dsn, "other__data", "other__writer", "fixture-other__writer") as other,
        ):
            writer.execute("CREATE TABLE consumer.dlt_events (id bigint)")
            writer.execute("INSERT INTO consumer.dlt_events VALUES (1)")
            writer.execute("CREATE TABLE consumer.dbt_model AS SELECT * FROM consumer.dlt_events")
            assert reader.execute("SELECT id FROM consumer.dbt_model").fetchone() == (1,)
            assert reader.execute("SELECT count(*) FROM managed.events").fetchone() == (0,)
            expect_denied(lambda: writer.execute("CREATE TABLE managed.forbidden (id int)"))
            expect_denied(lambda: reader.execute("SET ROLE demo__readers"))
            expect_denied(lambda: reader.execute("INSERT INTO consumer.dlt_events VALUES (2)"))
            other.execute("CREATE TABLE consumer.isolated AS SELECT 1 AS id")
            assert other.execute("SELECT count(*) FROM consumer.isolated").fetchone() == (1,)

            with connect(dsn, "demo__data") as admin:
                admin.execute("GRANT SELECT ON managed.events TO demo__reader")
                admin.execute("ALTER SCHEMA managed RENAME TO displaced")
            drift = reconcile(native, approvals, {}, lambda: None, now=NOW)
            assert drift[ids["managed"]]["status"] == "DRIFT", drift
            assert drift[ids["events"]]["status"] == "BLOCKED", drift
            assert drift[ids["other_connect"]]["status"] == "VERIFIED"
            with connect(dsn, "demo__data") as admin:
                admin.execute("ALTER SCHEMA displaced RENAME TO managed")

            with connect(dsn, "demo__data") as admin:
                admin.execute("GRANT SELECT ON managed.events TO PUBLIC")
            denied = reconcile(native, approvals, {ids["reader_events"]: {}}, lambda: None, now=NOW)
            assert denied[ids["reader_events"]]["status"] == "DRIFT", denied
            with connect(dsn, "demo__data") as admin:
                direct = one(
                    admin,
                    """
                    SELECT EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
                                  WHERE c.oid='managed.events'::regclass
                                    AND a.grantee='demo__readers'::regrole AND a.privilege_type='SELECT')
                """,
                )[0]
                assert not direct
                admin.execute("REVOKE SELECT ON managed.events FROM PUBLIC")

            expired = reconcile(
                native, approvals, {ids["reader_events"]: {}}, lambda: None, now=LATER
            )
            assert expired[ids["reader_connect"]]["status"] == "DRIFT", expired
            expect_denied(
                lambda: connect(dsn, "demo__data", "demo__reader", "fixture-demo__reader")
            )
        expired = reconcile(native, approvals, {}, lambda: None, now=LATER)
        assert expired[ids["reader_connect"]]["status"] == "EXPIRED", expired
        revoked = {ids["reader_events"]: {}, ids["reader_member"]: {}, ids["future_tables"]: {}}
        result = reconcile(native, approvals, revoked, lambda: None, now=LATER)
        for sha in revoked:
            assert result[sha]["status"] == "REVOKED", result
        with connect(dsn, "demo__data") as admin:
            assert not one(admin, "SELECT pg_has_role('demo__reader','demo__readers','USAGE')")[0]
            assert one(
                admin, "SELECT has_table_privilege('demo__readers','consumer.dbt_model','SELECT')"
            )[0]
        with connect(dsn, "demo__data", "demo__writer", "fixture-demo__writer") as writer:
            writer.execute("CREATE TABLE consumer.created_after_revocation (id int)")
        with connect(dsn, "demo__data") as admin:
            assert not one(
                admin,
                "SELECT has_table_privilege('demo__readers','consumer.created_after_revocation','SELECT')",
            )[0]
        print(
            f"PASS: {len(approvals)} contratos, idempotência, dois consumidores, SCRAM, "
            "dependências, adoção, recovery, drift, recibo CONNECT de DEV e revogação/expiração"
        )
    finally:
        native.close()


def main():
    name = "pgmanager-ci-" + secrets.token_hex(6)
    password = secrets.token_hex(20)
    docker(
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "--publish",
        "127.0.0.1::5432",
        "--tmpfs",
        "/var/lib/postgresql:rw,size=1g",
        "-e",
        f"POSTGRES_PASSWORD={password}",
        "-e",
        "POSTGRES_HOST_AUTH_METHOD=scram-sha-256",
        IMAGE,
    )
    try:
        port = docker("port", name, "5432/tcp").rsplit(":", 1)[1]
        dsn = f"host=127.0.0.1 port={port} user=postgres password={password} sslmode=disable"
        for _ in range(60):
            try:
                with connect(dsn, "postgres"):
                    break
            except psycopg.OperationalError:
                time.sleep(1)
        else:
            raise AssertionError("Fixture descartável indisponível")
        run(dsn)
    finally:
        docker("rm", "-f", name)


if __name__ == "__main__":
    main()
