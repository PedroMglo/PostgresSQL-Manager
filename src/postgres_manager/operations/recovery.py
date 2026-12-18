import hashlib
import re
import tempfile
import time
import uuid
from pathlib import Path

from ..adapters.docker import docker, psql_args, run
from ..settings import STATE
from .backup import gpg_args, safe_unpack, sha256
from .state import atomic_json, now


def restore_test(
    archive=None, restore_image=None, temporary_volume=None, retain=False, *, expected_source=None
):
    files = sorted((STATE / "backups").glob("pgops-*.gpg"))
    path = Path(archive) if archive else (files[-1] if files else None)
    if path is None or path.is_symlink() or not path.is_file():
        raise ValueError("Backup regular em falta")
    archive_stat = path.stat()
    start = time.monotonic()
    target = "pgops-restore-" + uuid.uuid4().hex[:12]
    bootstrap = "postgres"
    result = {"status": "FAILED", "archive": path.name, "started_at": now(), "databases": []}
    with tempfile.TemporaryDirectory(prefix="restore-", dir=STATE) as tmp:
        area = Path(tmp)
        tar = area / "backup.tar"
        run(gpg_args() + ["--output", str(tar), "--decrypt", str(path)], timeout=1800)
        manifest = safe_unpack(tar, area)
        source = manifest.get("source")
        if expected_source is not None and source != expected_source:
            raise ValueError("O arquivo não comprova a identidade PostgreSQL da origem aprovada")
        if not manifest["databases"]:
            raise ValueError("Restauro de teste exige pelo menos uma base autenticada")
        # Imagem da captura, sem pull implícito. Sem portas, rede ou PGDATA de produção.
        image = restore_image or manifest["instance"]["image_id"]
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
            raise ValueError("Restauro exige image ID imutável local sha256")
        start_restore_container(target, bootstrap, image, temporary_volume)
        try:
            globals_snapshot = (area / "globals.sql").read_bytes()
            prepare_restore_container(target, bootstrap, globals_snapshot)

            def replay_schema(database, archive_bytes, restriction):
                reference = "pgops-restore-" + uuid.uuid4().hex[:12]
                start_restore_container(reference, bootstrap, image)
                try:
                    prepare_restore_container(reference, bootstrap, globals_snapshot)
                    restore_database(reference, bootstrap, archive_bytes, schema_only=True)
                    return dump_schema(reference, bootstrap, database, restriction)
                finally:
                    docker("rm", "-f", reference)

            for db in manifest["databases"]:
                name = db["name"]
                archive_bytes = (area / db["file"]).read_bytes()
                restore_database(target, bootstrap, archive_bytes)
                schema_method = verify_restored_schema(
                    target, bootstrap, name, archive_bytes, replay_schema=replay_schema
                )
                # Comparar o archive com novo dump do restauro: dados COPY e sequência,
                # sem consultar produção em mudança nem escrever plaintext nos relatórios.
                original = docker(
                    "exec",
                    "-i",
                    target,
                    "pg_restore",
                    "--data-only",
                    "--file=-",
                    data=archive_bytes,
                    timeout=300,
                )
                restored = docker(
                    "exec",
                    "--env",
                    f"PGDATABASE={name}",
                    target,
                    "pg_dump",
                    "-U",
                    bootstrap,
                    "--data-only",
                    timeout=300,
                )
                a, b = copy_fingerprints(original), copy_fingerprints(restored)
                if a != b:
                    raise RuntimeError("Conteúdo restaurado difere do dump autenticado")
                objects = (
                    execute_restore_sql(
                        target,
                        bootstrap,
                        b"SELECT count(*) FROM pg_class WHERE relnamespace NOT IN (SELECT oid FROM pg_namespace WHERE nspname LIKE 'pg_%' OR nspname='information_schema');",
                        name,
                    )
                    .decode()
                    .strip()
                )
                result["databases"].append(
                    {
                        "name": name,
                        "copy_tables": len(a["tables"]),
                        "rows": sum(v["rows"] for v in a["tables"].values()),
                        "sequences": len(a["sequences"]),
                        "relations": int(objects),
                        "data_comparison": "PASS",
                        "schema_security_comparison": "PASS",
                        "schema_comparison_method": schema_method,
                    }
                )
            verify_restored_globals(target, bootstrap, globals_snapshot)
            archive_digest = sha256(path)
            current_stat = path.stat()
            if path.is_symlink() or any(
                getattr(current_stat, field) != getattr(archive_stat, field)
                for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
            ):
                raise ValueError("O arquivo cifrado mudou durante o ensaio de restauro")
            result.update(
                status="PASS",
                finished_at=now(),
                elapsed_seconds=round(time.monotonic() - start, 2),
                archive_sha256=archive_digest,
                source=source,
                global_security_comparison="PASS",
                isolation="network=none; no ports; tmpfs PGDATA; no application execution",
                restore_image=image,
                server_version=execute_restore_sql(target, bootstrap, b"SHOW server_version;")
                .decode()
                .strip(),
            )
            atomic_json(STATE / "last-restore.json", result)
        finally:
            # Só o nome aleatório acabado de criar por esta execução.
            if not retain or result["status"] != "PASS":
                docker("rm", "-f", target)
    if retain:
        result["temporary_container"] = target
    return result


def start_restore_container(target, bootstrap, image, temporary_volume=None):
    docker(
        "run",
        "-d",
        "--pull=never",
        "--name",
        target,
        "--label",
        "postgres-ops=restore-test",
        "--network",
        "none",
        "--memory",
        "1g",
        "--cpus",
        "1",
        "--pids-limit",
        "256",
        "--security-opt",
        "no-new-privileges:true",
        *(
            ["--mount", f"type=volume,src={temporary_volume},dst=/var/lib/postgresql"]
            if temporary_volume
            else ["--tmpfs", "/var/lib/postgresql:rw,nosuid,size=1g"]
        ),
        "-e",
        "POSTGRES_HOST_AUTH_METHOD=trust",
        "-e",
        f"POSTGRES_USER={bootstrap}",
        "-e",
        "POSTGRES_DB=restore_admin",
        image,
    )


def execute_restore_sql(target, bootstrap, sql, database="restore_admin"):
    argv = psql_args(target, database)
    argv[-4] = bootstrap
    return run(argv, data=sql, timeout=1800)


def prepare_restore_container(target, bootstrap, globals_snapshot):
    for _ in range(60):
        try:
            docker(
                "exec",
                target,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-U",
                bootstrap,
                "-d",
                "restore_admin",
            )
            break
        except RuntimeError:
            time.sleep(1)
    else:
        raise RuntimeError("Cluster isolado não ficou pronto")

    # initdb already created postgres. Preserve the remaining role attributes and grants.
    globals_sql = b"".join(
        line
        for line in globals_snapshot.splitlines(keepends=True)
        if line.strip() != b"CREATE ROLE postgres;"
    )
    execute_restore_sql(target, bootstrap, globals_sql)
    # --create restores the original database settings, owner and ACL.
    docker("exec", target, "dropdb", "-U", bootstrap, "--", "postgres")


def restore_database(target, bootstrap, archive, *, schema_only=False):
    docker(
        "exec",
        "-i",
        target,
        "pg_restore",
        "-U",
        bootstrap,
        "--dbname=restore_admin",
        "--create",
        "--exit-on-error",
        *(["--schema-only"] if schema_only else []),
        data=archive,
        timeout=1800,
    )


def dump_schema(target, bootstrap, database, restriction):
    return docker(
        "exec",
        "--env",
        f"PGDATABASE={database}",
        target,
        "pg_dump",
        "-U",
        bootstrap,
        "--schema-only",
        "--create",
        restriction,
        timeout=300,
    )


def verify_restored_schema(target, bootstrap, database, archive, *, replay_schema=None):
    # Render for comparison only. Reconnect commands also carry this generated key.
    restriction = f"--restrict-key={uuid.uuid4().hex}"
    expected = docker(
        "exec",
        "-i",
        target,
        "pg_restore",
        "--schema-only",
        "--create",
        restriction,
        "--file=-",
        data=archive,
        timeout=300,
    )
    actual = dump_schema(target, bootstrap, database, restriction)
    actual_fingerprint = dump_metadata_fingerprint(actual)
    if dump_metadata_fingerprint(expected) == actual_fingerprint:
        return "archive"
    # PostgreSQL may reformat equivalent definitions when it parses the dump.
    # Compare against a schema-only replay of the authenticated bytes in a fresh cluster.
    if replay_schema is not None:
        replayed = replay_schema(database, archive, restriction)
        if dump_metadata_fingerprint(replayed) == actual_fingerprint:
            return "postgresql_replay"
    raise RuntimeError("DDL, ownership ou ACL restaurados divergem do dump autenticado")


def verify_restored_globals(target, bootstrap, expected):
    actual = docker("exec", target, "pg_dumpall", "-U", bootstrap, "--globals-only", timeout=120)
    if dump_metadata_fingerprint(expected) != dump_metadata_fingerprint(actual):
        raise RuntimeError("Roles ou recursos globais restaurados divergem do dump autenticado")


def dump_metadata_fingerprint(dump):
    """Ignore only dump version comments and the generated restriction envelope."""
    lines = dump.splitlines(keepends=True)
    omitted = set()
    key = None
    for index, line in enumerate(lines):
        if line.startswith((b"-- Dumped from database version ", b"-- Dumped by pg_dump version ")):
            omitted.add(index)
        elif match := re.fullmatch(rb"\\restrict ([A-Za-z0-9]+)\r?\n", line):
            if key is not None:
                raise ValueError("Envelope de restrição duplicado no dump")
            key = match[1]
            omitted.add(index)
        elif line.strip() and not line.startswith(b"--"):
            break
    if key is not None:
        for index in range(len(lines) - 1, -1, -1):
            line = lines[index].rstrip(b"\r\n")
            if not line or line.startswith(b"--"):
                continue
            if line == b"\\unrestrict " + key:
                omitted.add(index)
                break
            raise ValueError("Envelope de restrição incompleto ou divergente no dump")
        else:
            raise ValueError("Envelope de restrição incompleto no dump")
    return hashlib.sha256(
        b"".join(line for index, line in enumerate(lines) if index not in omitted)
    ).hexdigest()


def copy_fingerprints(sql):
    tables, sequences, large_objects = {}, [], []
    current, rows = None, []
    for line in sql.splitlines():
        if current is not None:
            if line == b"\\.":
                tables[current] = {
                    "rows": len(rows),
                    "digest": hashlib.sha256(b"\n".join(sorted(rows))).hexdigest(),
                }
                current, rows = None, []
            else:
                rows.append(hashlib.sha256(line).digest())
        elif line.startswith(b"COPY "):
            current = line.decode()
        elif line.startswith(b"SELECT pg_catalog.setval("):
            sequences.append(line.decode())
        elif line.startswith(
            (b"SELECT pg_catalog.lo_", b"SELECT pg_catalog.lowrite(", b"ALTER LARGE OBJECT ")
        ) or (line.startswith((b"GRANT ", b"REVOKE ")) and b" ON LARGE OBJECT " in line):
            # Preserve the order of the native LO open/write/close commands.
            large_objects.append(line)
    if current is not None:
        raise ValueError("COPY incompleto")
    return {
        "tables": tables,
        "sequences": sorted(sequences),
        "large_objects": hashlib.sha256(b"\n".join(large_objects)).hexdigest(),
    }
