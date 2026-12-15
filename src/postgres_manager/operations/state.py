import contextlib
import datetime as dt
import fcntl
import json
import os
import tempfile
from pathlib import Path

from ..settings import STATE


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def private_dir(path):
    if path.is_symlink():
        raise ValueError("Diretório privado não pode ser symlink")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise ValueError("Diretório privado deve pertencer ao operador e ter modo 0700")


def atomic_json(path, obj):
    with tempfile.NamedTemporaryFile(
        mode="w",
        dir=path.parent,
        encoding="utf-8",
        prefix=f".{path.name}.",
        delete=False,
    ) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(obj, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


@contextlib.contextmanager
def operation_lock():
    private_dir(STATE)
    with (STATE / "operation.lock").open("a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise RuntimeError("Outra operação de backup/restauro está em curso") from e
        yield
