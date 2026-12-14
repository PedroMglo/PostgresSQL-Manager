import json
import subprocess
from pathlib import Path

from ..settings import CONTAINER, DOCKER, ROOT, STATE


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
