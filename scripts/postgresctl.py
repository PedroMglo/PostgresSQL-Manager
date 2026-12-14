#!/usr/bin/env python3
"""Operação explícita do PostgreSQL Docker; consultas sem texto SQL de clientes."""

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = Path(
    os.environ.get("POSTGRES_OPS_STATE", str(Path.home() / ".local/state/postgresql-manager"))
)
CONTAINER = os.environ.get("POSTGRES_OPS_CONTAINER", "postgresql-manager")
CONTEXT = os.environ.get("POSTGRES_OPS_DOCKER_CONTEXT", "default")
DOCKER = ["docker", "--context", CONTEXT]
READ_ONLY = [
    "status",
    "health",
    "inventory",
    "connections",
    "databases",
    "roles",
    "sizes",
    "locks",
    "slow-queries",
    "maintenance-check",
    "backup-status",
    "security-check",
    "config-diff",
    "doctor",
    "metrics",
]


def run(argv, *, data=None, timeout=60):
    p = subprocess.run(
        argv,
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if p.returncode:
        if STATE.exists():
            with (STATE / "last-command-error.private.log").open("wb") as log:
                log.write(p.stderr)
        # stderr pode conter SQL/dados de aplicação; não o propagar para logs públicos.
        raise RuntimeError(
            f"{Path(argv[0]).name}: operação falhou (exit {p.returncode}); consultar diagnóstico privado"
        )
    return p.stdout


def docker(*args, data=None, timeout=60):
    return run(DOCKER + list(args), data=data, timeout=timeout)


def psql_args(container, db="postgres"):
    # PGDATABASE evita interpretar nomes como uma connection string.
    return DOCKER + [
        "exec",
        "-i",
        "--user",
        "postgres",
        "-e",
        f"PGDATABASE={db}",
        container,
        "psql",
        "-X",
        "-w",
        "-U",
        "postgres",
        "-Atq",
        "-v",
        "ON_ERROR_STOP=1",
    ]


def query(sql, db="postgres", container=CONTAINER, user="postgres"):
    argv = psql_args(container, db)
    argv[-4] = user  # posição de -U USER, validada por testes
    wrapped = (
        "BEGIN READ ONLY; SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'; "
        "SELECT COALESCE(json_agg(row_to_json(q)), '[]'::json)::text FROM ("
        + sql.strip().rstrip(";")
        + ") q; COMMIT;"
    )
    return json.loads(run(argv, data=wrapped.encode()).decode())


def diagnostic(name, db="postgres"):
    return query((ROOT / "sql/diagnostics" / f"{name}.sql").read_text(), db)


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def private_dir(path):
    if path.is_symlink():
        raise ValueError("Diretório privado não pode ser symlink")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise ValueError("Diretório privado deve pertencer ao operador e ter modo 0700")


def secure_key():
    key = STATE / "recovery.key"
    if (
        key.is_symlink()
        or not key.is_file()
        or key.stat().st_uid != os.getuid()
        or key.stat().st_mode & 0o077
    ):
        raise ValueError("Chave de recuperação ausente ou insegura; executar init-backup")
    return key


def atomic_json(path, obj):
    tmp = path.with_suffix(".tmp")
    with tmp.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


@contextlib.contextmanager
def operation_lock():
    private_dir(STATE)
    with (STATE / "operation.lock").open("a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise RuntimeError("Outra operação de backup/restauro está em curso") from e
        yield


def inspect():
    obj = json.loads(docker("inspect", CONTAINER))[0]
    return {
        "container": CONTAINER,
        "status": obj["State"]["Status"],
        "health": obj["State"].get("Health", {}).get("Status", "unknown"),
        "image_id": obj["Image"],
        "image": obj["Config"]["Image"],
        "memory_limit_bytes": obj["HostConfig"]["Memory"],
        "nano_cpus": obj["HostConfig"]["NanoCpus"],
        "restart_count": obj["RestartCount"],
        "oom_killed": obj["State"]["OOMKilled"],
        "ports": obj["NetworkSettings"]["Ports"],
        "networks": sorted(obj["NetworkSettings"]["Networks"]),
    }


def health():
    start = time.monotonic()
    q = query(
        "SELECT current_database() AS database, current_setting('server_version') AS version, pg_is_in_recovery() AS recovery"
    )
    return {
        "observed_at": now(),
        "status": inspect(),
        "sql": q,
        "roundtrip_ms": round((time.monotonic() - start) * 1000, 2),
    }


def inventory():
    obj = {
        "observed_at": now(),
        "instance": inspect(),
        "databases": diagnostic("databases"),
        "roles": diagnostic("roles"),
        "memberships": diagnostic("memberships"),
        "settings": diagnostic("settings"),
        "security": diagnostic("security"),
        "replication": diagnostic("replication"),
        "tablespaces": diagnostic("tablespaces"),
        "database_settings": diagnostic("database-settings"),
        "credential_types": diagnostic("credentials"),
        "per_database": {},
    }
    for db in obj["databases"]:
        if db["datallowconn"] and not db["datistemplate"]:
            name = db["datname"]
            obj["per_database"][name] = {
                k: diagnostic(k, name)
                for k in (
                    "extensions",
                    "objects",
                    "grants",
                    "maintenance",
                    "indexes",
                    "constraints",
                )
            }
    return obj


def backup_status():
    files = sorted((STATE / "backups").glob("pgops-*.gpg"))
    if not files:
        return {"status": "MISSING", "age_hours": None}
    newest = files[-1]
    age = (time.time() - newest.stat().st_mtime) / 3600
    offsite_file = STATE / "last-offsite.json"
    offsite = json.loads(offsite_file.read_text()) if offsite_file.exists() else {}
    independent = (
        "VERIFIED"
        if offsite.get("archive") == newest.name and offsite.get("sha256") == sha256(newest)
        else "MISSING"
    )
    return {
        "status": "OK" if age < 30 else "STALE",
        "age_hours": round(age, 2),
        "archive": newest.name,
        "count": len(files),
        "independent_copy": independent,
        "bytes": newest.stat().st_size,
        "last_attempt": json.loads((STATE / "last-attempt.json").read_text())
        if (STATE / "last-attempt.json").exists()
        else {},
    }


def init_backup():
    private_dir(STATE)
    key = STATE / "recovery.key"
    with key.open("x") as f:
        f.write(os.urandom(32).hex() + "\n")
        f.flush()
        os.fsync(f.fileno())
    return {"created": str(key), "custody": "PENDING: guardar no KeePassXC e cópia independente"}


def gpg_args():
    private_dir(STATE / "gnupg")
    return [
        "gpg",
        "--homedir",
        str(STATE / "gnupg"),
        "--batch",
        "--yes",
        "--pinentry-mode",
        "loopback",
        "--no-symkey-cache",
        "--passphrase-file",
        str(secure_key()),
    ]


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def backup():
    key = secure_key()
    del key
    dest = STATE / "backups"
    private_dir(dest)
    dbs = diagnostic("databases")
    required = sum(d["bytes"] for d in dbs) * 3 + 256 * 1024**2
    if shutil.disk_usage(dest).free < required:
        raise RuntimeError("Espaço insuficiente para backup e validação")
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    manifest = {
        "contract": "postgres-ops.backup.v1",
        "started_at": now(),
        "instance": inspect(),
        "databases": [],
        "files": {},
        "scope": "cluster logical; snapshots por DB, sem consistência entre DBs; sem ficheiros TLS privados ou dados externos ao cluster",
    }
    with tempfile.TemporaryDirectory(prefix="capture-", dir=STATE) as tmp:
        area = Path(tmp)
        for idx, db in enumerate(dbs):
            if db["datistemplate"] or not db["datallowconn"]:
                continue
            name = db["datname"]
            filename = f"db-{idx:03}.dump"
            # stdout em ficheiro; nada de dados de produção na memória/logs do operador.
            with (area / filename).open("wb") as out:
                p = subprocess.run(
                    DOCKER
                    + [
                        "exec",
                        "--user",
                        "postgres",
                        "-e",
                        f"PGDATABASE={name}",
                        CONTAINER,
                        "pg_dump",
                        "-w",
                        "-U",
                        "postgres",
                        "-Fc",
                        "--lock-wait-timeout=5s",
                    ],
                    stdout=out,
                    stderr=subprocess.PIPE,
                    timeout=1800,
                    check=False,
                )
            if p.returncode:
                raise RuntimeError(
                    f"pg_dump falhou (exit {p.returncode}); backup incompleto não publicado"
                )
            manifest["databases"].append({"name": name, "file": filename, "owner": db["owner"]})
        (area / "globals.sql").write_bytes(
            docker(
                "exec",
                "--user",
                "postgres",
                CONTAINER,
                "pg_dumpall",
                "-w",
                "-U",
                "postgres",
                "--globals-only",
                timeout=120,
            )
        )
        # Configuração e HBA cifrados: podem conter referências privadas.
        for field in ("config_file", "hba_file", "ident_file"):
            path = query(f"SELECT current_setting('{field}') AS path")[0]["path"]
            (area / f"{field}.conf").write_bytes(docker("exec", CONTAINER, "cat", path))
        auto = (
            query("SELECT current_setting('data_directory') AS path")[0]["path"]
            + "/postgresql.auto.conf"
        )
        (area / "auto.conf").write_bytes(docker("exec", CONTAINER, "cat", auto))
        for path in area.iterdir():
            manifest["files"][path.name] = sha256(path)
        manifest["finished_at"] = now()
        atomic_json(area / "manifest.json", manifest)
        tar = area / "backup.tar"
        with tarfile.open(tar, "w") as archive:
            for path in area.iterdir():
                if path != tar:
                    archive.add(path, arcname=path.name, recursive=False)
        partial = dest / f".pgops-{stamp}.partial"
        run(
            gpg_args()
            + ["--cipher-algo", "AES256", "--output", str(partial), "--symmetric", str(tar)],
            timeout=1800,
        )
        # A verificação criptográfica lê integralmente o ciphertext antes de publicar.
        run(gpg_args() + ["--output", os.devnull, "--decrypt", str(partial)], timeout=1800)
        with partial.open("rb") as f:
            os.fsync(f.fileno())
        final = dest / f"pgops-{stamp}.gpg"
        partial.replace(final)
        receipt = {
            "status": "PASS",
            "finished_at": now(),
            "archive": final.name,
            "sha256": sha256(final),
            "databases": len(manifest["databases"]),
        }
        atomic_json(STATE / "last-backup.json", receipt)
        # Apenas arquivos com o padrão estrito deste programa; nunca seguir symlinks.
        candidates = sorted(
            p
            for p in dest.iterdir()
            if p.is_file()
            and not p.is_symlink()
            and re.fullmatch(r"pgops-\d{8}T\d{12}Z\.gpg", p.name)
        )
        for old in candidates[:-7]:
            old.unlink()
        return receipt


def safe_unpack(archive, area):
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        names = [m.name for m in members]
        if len(names) != len(set(names)) or any(
            not m.isfile() or "/" in m.name or m.name in (".", "..") for m in members
        ):
            raise ValueError("Arquivo com entradas inseguras/duplicadas")
        tar.extractall(area, members=members, filter="data")
    manifest = json.loads((area / "manifest.json").read_text())
    if manifest.get("contract") != "postgres-ops.backup.v1":
        raise ValueError("Contrato de backup desconhecido")
    for name, digest in manifest["files"].items():
        if Path(name).name != name or sha256(area / name) != digest:
            raise ValueError("Integridade do manifesto falhou")
    for db in manifest["databases"]:
        if db["file"] not in manifest["files"] or not re.fullmatch(r"db-\d{3}\.dump", db["file"]):
            raise ValueError("Dump não autenticado pelo manifesto")
    return manifest


def sync_offsite(path=None):
    mount_path = os.environ.get("POSTGRES_OPS_OFFSITE_MOUNT")
    if not mount_path:
        raise RuntimeError("Destino independente por configurar; backup local preservado")
    mount = Path(mount_path)
    if not mount.is_mount() or mount.stat().st_dev == STATE.stat().st_dev:
        raise RuntimeError("Disco independente não montado; backup local preservado")
    dest = mount / "postgres-ops"
    private_dir(dest)
    files = sorted((STATE / "backups").glob("pgops-*.gpg"))
    source = Path(path) if path else (files[-1] if files else None)
    if source is None or source.is_symlink():
        raise ValueError("Backup regular em falta")
    final = dest / source.name
    partial = dest / ("." + source.name + ".partial")
    with source.open("rb") as src, partial.open("wb") as out:
        shutil.copyfileobj(src, out)
        out.flush()
        os.fsync(out.fileno())
    digest = sha256(source)
    if sha256(partial) != digest:
        raise RuntimeError("Cópia independente não corresponde ao arquivo")
    partial.replace(final)
    atomic_json(
        STATE / "last-offsite.json",
        {"status": "PASS", "at": now(), "archive": source.name, "sha256": digest},
    )
    files = sorted(
        p
        for p in dest.iterdir()
        if not p.is_symlink() and re.fullmatch(r"pgops-\d{8}T\d{12}Z\.gpg", p.name)
    )
    for old in files[:-14]:
        old.unlink()
    return {
        "status": "PASS",
        "archive": source.name,
        "sha256": digest,
        "independent_filesystem": True,
    }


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


def doctor():
    issues = []
    h = health()
    m = diagnostic("metrics")[0]
    if h["status"]["health"] != "healthy":
        issues.append("container_unhealthy")
    if m["connections"] >= m["max_connections"] * 0.8:
        issues.append("connections_high")
    if m["long_transactions"]:
        issues.append("long_transactions")
    if m["blocked"]:
        issues.append("blocked_sessions")
    space = shutil.disk_usage(STATE if STATE.exists() else ROOT)
    if space.free / space.total < 0.15:
        issues.append("disk_free_below_15pct")
    bs = backup_status()
    if bs.get("independent_copy") != "VERIFIED":
        issues.append("independent_copy_missing")
    if bs["status"] != "OK":
        issues.append("backup_" + bs["status"].lower())
    if bs.get("last_attempt") and bs["last_attempt"]["status"] != "PASS":
        issues.append("last_backup_attempt_failed")
    # Não alegar patch completo a partir apenas da major.
    if tuple(map(int, h["sql"][0]["version"].split()[0].split("."))) < (18, 7):
        issues.append("server_below_security_baseline_18_7")
    return {
        "observed_at": now(),
        "status": "WARN" if issues else "OK",
        "issues": issues,
        "health": h,
        "metrics": m,
        "backup": bs,
        "disk_free_bytes": space.free,
    }


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Consultas: read-only. init-backup/backup/restore-test: escrita local explícita. Nunca altera produção, roles, configurações ou serviços.",
    )
    parser.add_argument(
        "command", choices=READ_ONLY + ["init-backup", "backup", "restore-test", "sync-offsite"]
    )
    parser.add_argument("--json", action="store_true", help="JSON estável para automação")
    parser.add_argument("--database", default="postgres", help="Base para diagnósticos locais")
    parser.add_argument("--archive", help="Arquivo cifrado para restore-test (omissão: último)")
    parser.add_argument(
        "--restore-image", help="Image ID local imutável para ensaio de atualização"
    )
    args = parser.parse_args()
    try:
        c = args.command
        if c in ("init-backup", "backup", "restore-test", "sync-offsite"):
            with operation_lock():
                if c == "init-backup":
                    obj = init_backup()
                elif c == "sync-offsite":
                    obj = sync_offsite()
                elif c == "restore-test":
                    obj = restore_test(args.archive, args.restore_image)
                else:
                    try:
                        obj = backup()
                        obj["offsite"] = sync_offsite()
                    except Exception:
                        atomic_json(STATE / "last-attempt.json", {"status": "FAILED", "at": now()})
                        raise
                    atomic_json(STATE / "last-attempt.json", {"status": "PASS", "at": now()})
        elif c == "status":
            obj = inspect()
        elif c == "health":
            obj = health()
        elif c == "inventory":
            obj = inventory()
        elif c == "backup-status":
            obj = backup_status()
        elif c == "doctor":
            obj = doctor()
        elif c == "config-diff":
            current = diagnostic("settings")
            baseline_file = ROOT / "local/baseline.json"
            baseline = (
                json.loads(baseline_file.read_text())["settings"] if baseline_file.exists() else []
            )
            by_name = {r["name"]: r for r in baseline}
            obj = {
                "baseline_available": bool(baseline),
                "changes": [
                    {
                        "name": r["name"],
                        "reviewed": by_name[r["name"]]["setting"],
                        "current": r["setting"],
                        "unit": r["unit"],
                    }
                    for r in current
                    if r["name"] in by_name and r["setting"] != by_name[r["name"]]["setting"]
                ],
                "pending_restart": [r for r in current if r["pending_restart"]],
                "scope": "drift contra snapshot revisto; não é estado desejado nem aplica ficheiros",
            }
        elif c == "security-check":
            obj = {
                "hba": diagnostic("security"),
                "credential_types": diagnostic("credentials"),
                "administrative_roles": [
                    r
                    for r in diagnostic("roles")
                    if any(
                        r[k]
                        for k in (
                            "rolsuper",
                            "rolcreaterole",
                            "rolcreatedb",
                            "rolreplication",
                            "rolbypassrls",
                        )
                    )
                ],
                "network": inspect()["ports"],
            }
        elif c == "slow-queries":
            exists = query(
                "SELECT EXISTS(SELECT FROM pg_extension WHERE extname='pg_stat_statements') AS installed",
                args.database,
            )[0]["installed"]
            obj = (
                diagnostic("slow", args.database)
                if exists
                else {
                    "status": "UNAVAILABLE",
                    "reason": "pg_stat_statements não instalado nesta base",
                }
            )
        else:
            names = {"maintenance-check": "maintenance", "security-check": "security"}
            obj = diagnostic(names.get(c, c), args.database)
        print(json.dumps(obj, indent=2, ensure_ascii=False))
        if c == "doctor" and obj["status"] != "OK":
            return 2
        if c == "backup-status" and (
            obj["status"] != "OK"
            or obj.get("last_attempt", {}).get("status") == "FAILED"
            or obj.get("independent_copy") != "VERIFIED"
        ):
            return 2
        return 0
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as e:
        # Nunca imprimir SQL, stderr, DSNs ou passwords de subprocessos.
        print(
            json.dumps(
                {
                    "status": "ERROR",
                    "error": str(e)
                    if not isinstance(e, subprocess.TimeoutExpired)
                    else "Operação excedeu o prazo",
                }
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
