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


def restore_test(archive=None, restore_image=None, temporary_volume=None, retain=False):
    files = sorted((STATE / "backups").glob("pgops-*.gpg"))
    path = Path(archive) if archive else (files[-1] if files else None)
    if path is None or path.is_symlink() or not path.is_file():
        raise ValueError("Backup regular em falta")
    start = time.monotonic()
    target = "pgops-restore-" + uuid.uuid4().hex[:12]
    bootstrap = "postgres"
    result = {"status": "FAILED", "archive": path.name, "started_at": now(), "databases": []}
    with tempfile.TemporaryDirectory(prefix="restore-", dir=STATE) as tmp:
        area = Path(tmp)
        tar = area / "backup.tar"
        run(gpg_args() + ["--output", str(tar), "--decrypt", str(path)], timeout=1800)
        manifest = safe_unpack(tar, area)
        # Imagem da captura, sem pull implícito. Sem portas, rede ou PGDATA de produção.
        image = restore_image or manifest["instance"]["image_id"]
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
            raise ValueError("Restauro exige image ID imutável local sha256")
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
        try:
            for _ in range(60):
                try:
                    docker("exec", target, "pg_isready", "-U", bootstrap, "-d", "restore_admin")
                    break
                except RuntimeError:
                    time.sleep(1)
            else:
                raise RuntimeError("Cluster isolado não ficou pronto")

            def execute(data, db="restore_admin"):
                argv = psql_args(target, db)
                argv[-4] = bootstrap
                return run(argv, data=data, timeout=1800)

            # O grantor original deve criar as roles para conservar ADMIN OPTION.
            # initdb já criou postgres; aplicar os seus atributos, omitindo só o CREATE duplicado.
            globals_sql = (area / "globals.sql").read_bytes()
            globals_sql = b"".join(
                line
                for line in globals_sql.splitlines(keepends=True)
                if line.strip() != b"CREATE ROLE postgres;"
            )
            execute(globals_sql)
            # A base postgres do initdb é vazia e pertence exclusivamente a este teste.
            # Removê-la permite --create conservar ACL, settings e ownership de cada DB.
            docker("exec", target, "dropdb", "-U", bootstrap, "--", "postgres")
            for db in manifest["databases"]:
                name = db["name"]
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
                    data=(area / db["file"]).read_bytes(),
                    timeout=1800,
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
                    data=(area / db["file"]).read_bytes(),
                    timeout=300,
                )
                restored = docker(
                    "exec",
                    target,
                    "pg_dump",
                    "-U",
                    bootstrap,
                    "-d",
                    name,
                    "--data-only",
                    timeout=300,
                )
                a, b = copy_fingerprints(original), copy_fingerprints(restored)
                if a != b:
                    raise RuntimeError("Conteúdo restaurado difere do dump autenticado")
                objects = (
                    execute(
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
                    }
                )
            result.update(
                status="PASS",
                finished_at=now(),
                elapsed_seconds=round(time.monotonic() - start, 2),
                archive_sha256=sha256(path),
                isolation="network=none; no ports; tmpfs PGDATA; no application execution",
                restore_image=image,
                server_version=execute(b"SHOW server_version;").decode().strip(),
            )
            atomic_json(STATE / "last-restore.json", result)
        finally:
            # Só o nome aleatório acabado de criar por esta execução.
            if not retain or result["status"] != "PASS":
                docker("rm", "-f", target)
    if retain:
        result["temporary_container"] = target
    return result


def copy_fingerprints(sql):
    tables, sequences = {}, []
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
    if current is not None:
        raise ValueError("COPY incompleto")
    return {"tables": tables, "sequences": sorted(sequences)}
