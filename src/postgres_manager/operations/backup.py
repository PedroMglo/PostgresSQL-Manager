import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

from ..adapters.docker import diagnostic, docker, query, run
from ..infrastructure.container import inspect
from ..settings import CONTAINER, DOCKER, STATE
from .state import atomic_json, now, private_dir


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
