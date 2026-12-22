import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from contextlib import contextmanager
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


def file_snapshot(path):
    observed = path.lstat()
    if not stat.S_ISREG(observed.st_mode):
        raise ValueError("O arquivo não é um ficheiro regular")
    return {
        "device": observed.st_dev,
        "inode": observed.st_ino,
        "bytes": observed.st_size,
        "modified_ns": observed.st_mtime_ns,
        "changed_ns": observed.st_ctime_ns,
    }


@contextmanager
def offsite_directory(*, create=False):
    configured = os.environ.get("POSTGRES_OPS_OFFSITE_MOUNT")
    if not configured:
        raise RuntimeError("Destino independente por configurar; backup local preservado")
    mount = Path(configured)
    if mount.is_symlink() or not mount.is_mount():
        raise RuntimeError("Disco independente não montado; backup local preservado")
    expected_mount = mount.stat()
    device = expected_mount.st_dev
    identity = (device, expected_mount.st_ino)
    if device == STATE.stat().st_dev:
        raise RuntimeError("Disco independente não montado; backup local preservado")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    mount_fd = os.open(mount, flags)
    try:
        opened = os.fstat(mount_fd)
        if (opened.st_dev, opened.st_ino) != identity:
            raise RuntimeError("O volume independente mudou; backup local preservado")
        # A referência aberta impede fallback para o diretório sob o mountpoint.
        if create:
            private_dir(Path(f"/proc/self/fd/{mount_fd}/postgres-ops"))
        directory_fd = os.open("postgres-ops", flags, dir_fd=mount_fd)
        try:
            observed = os.fstat(directory_fd)
            if (
                observed.st_dev != device
                or observed.st_uid != os.getuid()
                or observed.st_mode & 0o077
            ):
                raise RuntimeError("Diretório da cópia independente inseguro")
            yield Path(f"/proc/self/fd/{directory_fd}"), directory_fd
            current = mount.stat()
            if not mount.is_mount() or (current.st_dev, current.st_ino) != identity:
                raise RuntimeError("O volume independente mudou; backup local preservado")
        finally:
            os.close(directory_fd)
    finally:
        os.close(mount_fd)


def independent_copy_status(archive, local, *, verify):
    receipt_path = STATE / "last-offsite.json"
    try:
        receipt = json.loads(receipt_path.read_text())
    except FileNotFoundError:
        return "MISSING"
    except (OSError, ValueError):
        return "UNVERIFIED"
    if not isinstance(receipt, dict) or receipt.get("status") != "PASS":
        return "UNVERIFIED"
    digest = receipt.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        return "UNVERIFIED"
    if receipt.get("archive") != archive.name:
        return "MISSING"
    try:
        with offsite_directory() as (directory, directory_fd):
            copy = directory / archive.name
            remote = file_snapshot(copy)
            if (
                remote["device"] != os.fstat(directory_fd).st_dev
                or remote["bytes"] != local["bytes"]
            ):
                return "DRIFT"
            if verify:
                verified = (
                    sha256(archive) == digest == sha256(copy)
                    and file_snapshot(archive) == local
                    and file_snapshot(copy) == remote
                )
            elif "local_file" in receipt and "offsite_file" in receipt:
                verified = local == receipt["local_file"] and remote == receipt["offsite_file"]
            else:
                return "UNVERIFIED"
            return "VERIFIED" if verified else "DRIFT"
    except FileNotFoundError:
        return "MISSING"
    except (OSError, RuntimeError):
        return "UNAVAILABLE"
    except ValueError:
        return "DRIFT"


def backup_status(*, verify_offsite=False):
    files = sorted(
        p for p in (STATE / "backups").glob("pgops-*.gpg") if not p.is_symlink() and p.is_file()
    )
    if not files:
        return {"status": "MISSING", "age_hours": None}
    newest = files[-1]
    local = file_snapshot(newest)
    age = (time.time_ns() - local["modified_ns"]) / 3_600_000_000_000
    return {
        "status": "OK" if age < 30 else "STALE",
        "age_hours": round(age, 2),
        "archive": newest.name,
        "count": len(files),
        "independent_copy": independent_copy_status(newest, local, verify=verify_offsite),
        "bytes": local["bytes"],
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


def source_identity():
    return query("""
        SELECT system_identifier::text,
               current_setting('server_version_num')::integer / 10000 AS major
        FROM pg_control_system()
        """)[0]


def dump_database(name, path):
    # O nome segue por variável de ambiente e o stdout fica no ficheiro privado.
    with path.open("wb") as out:
        result = subprocess.run(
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
    if result.returncode:
        raise RuntimeError(
            f"pg_dump falhou (exit {result.returncode}); backup incompleto não publicado"
        )


def backup(expected_source=None):
    key = secure_key()
    del key
    source = source_identity()
    if expected_source is not None and source != expected_source:
        raise ValueError("Origem Docker difere da instância aprovada para backup")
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
        "source": source,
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
            dump_database(name, area / filename)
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
        if source_identity() != source:
            raise RuntimeError("A identidade PostgreSQL mudou durante a captura")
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
            "source": source,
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
        names = {member.name for member in members}
        if len(names) != len(members) or any(
            not member.isfile()
            or "/" in member.name
            or member.name in ("", ".", "..", Path(archive).name)
            for member in members
        ):
            raise ValueError("Arquivo com entradas inseguras/duplicadas")
        if "manifest.json" not in names:
            raise ValueError("Arquivo sem manifesto")
        with tar.extractfile("manifest.json") as payload:
            manifest = json.load(payload)
        if not isinstance(manifest, dict) or manifest.get("contract") != "postgres-ops.backup.v1":
            raise ValueError("Contrato de backup desconhecido")

        files = manifest.get("files")
        databases = manifest.get("databases")
        if not isinstance(files, dict) or not isinstance(databases, list):
            raise ValueError("Inventário de backup inválido")
        if files.keys() != names - {"manifest.json"} or "globals.sql" not in files:
            raise ValueError("Manifesto não cobre exatamente os ficheiros do backup")

        database_names, database_files = set(), set()
        for database in databases:
            if not isinstance(database, dict):
                raise ValueError("Entrada de base de dados inválida")
            name, filename = database.get("name"), database.get("file")
            if not isinstance(name, str) or not name or "\0" in name:
                raise ValueError("Nome de base de dados inválido")
            if not isinstance(filename, str) or not re.fullmatch(r"db-\d{3}\.dump", filename):
                raise ValueError("Nome de dump inválido")
            if name in database_names or filename in database_files:
                raise ValueError("Inventário de bases ou dumps duplicados")
            database_names.add(name)
            database_files.add(filename)
        if database_files != {name for name in files if name.endswith(".dump")}:
            raise ValueError("Inventário de bases diverge dos dumps autenticados")

        tar.extractall(area, members=members, filter="data")
    for name, digest in files.items():
        if sha256(area / name) != digest:
            raise ValueError("Integridade do manifesto falhou")
    return manifest


def copy_independent_archive(
    source, dest, directory_fd, *, expected_sha256=None, verify_only=False
):
    """Publica ou verifica um arquivo exato no destino aberto, sem alterar a retenção."""
    local = file_snapshot(source)
    device = os.fstat(directory_fd).st_dev
    if local["device"] == device:
        raise ValueError("A origem e a cópia estão no mesmo dispositivo")
    final = dest / source.name
    digest = sha256(source)
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError("O arquivo de origem difere do SHA-256 aprovado")
    try:
        remote = file_snapshot(final)
    except FileNotFoundError:
        if verify_only:
            raise RuntimeError("A cópia independente registada está ausente") from None
        with tempfile.NamedTemporaryFile(dir=dest, prefix=".copy-", delete=False) as out:
            partial = Path(out.name)
            try:
                with source.open("rb") as src:
                    shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
                if sha256(partial) != digest or file_snapshot(source) != local:
                    raise RuntimeError("Cópia independente não corresponde ao arquivo estável")
                # Uma repetição concorrente nunca substitui um arquivo publicado.
                os.link(partial, final)
            finally:
                partial.unlink(missing_ok=True)
        os.fsync(directory_fd)
        remote = file_snapshot(final)
    if remote["device"] != device or sha256(final) != digest or file_snapshot(final) != remote:
        raise RuntimeError("A cópia independente existente diverge; arquivo preservado")
    if file_snapshot(source) != local:
        raise RuntimeError("O arquivo local mudou durante a verificação")
    return {
        "status": "PASS",
        "archive": source.name,
        "sha256": digest,
        "local_file": local,
        "offsite_file": remote,
    }


def sync_offsite(path=None):
    with offsite_directory(create=True) as (dest, directory_fd):
        files = sorted((STATE / "backups").glob("pgops-*.gpg"))
        source = Path(path) if path else (files[-1] if files else None)
        if source is None:
            raise ValueError("Backup regular em falta")
        proof = copy_independent_archive(source, dest, directory_fd)
        files = sorted(
            p
            for p in dest.iterdir()
            if not p.is_symlink() and re.fullmatch(r"pgops-\d{8}T\d{12}Z\.gpg", p.name)
        )
        for old in files[:-14]:
            old.unlink()
    atomic_json(
        STATE / "last-offsite.json",
        proof | {"at": now()},
    )
    return {
        "status": "PASS",
        "archive": source.name,
        "sha256": proof["sha256"],
        "independent_filesystem": True,
    }
