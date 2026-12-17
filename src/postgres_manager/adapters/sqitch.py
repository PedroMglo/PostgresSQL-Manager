"""Executa o Sqitch nativo a partir de scripts Git regulares e imutáveis."""

import os
import re
import secrets
import subprocess
from pathlib import Path

ALLOWED_SCRIPT = re.compile(r"(deploy|revert|verify)/[A-Za-z0-9_@./-]+\.sql\Z")
MAX_BUNDLE = 32 * 1024 * 1024


def git(repo, *args):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    process = subprocess.run(
        ["git", "-C", str(repo), *args], env=env, capture_output=True, timeout=30, check=False
    )
    if process.returncode:
        raise RuntimeError("Não foi possível ler a revisão SQL no checkout local")
    return process.stdout


def snapshot(repo, revision, path, destination):
    tree = git(repo, "ls-tree", "-r", "-z", "-l", revision, "--", path + "/")
    total = 0
    scripts = {kind: set() for kind in ("deploy", "revert", "verify")}
    for record in tree.split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        name = name.decode("utf-8").removeprefix(path + "/")
        match = ALLOWED_SCRIPT.fullmatch(name)
        if name != "sqitch.plan" and not match:
            continue
        relative = Path(name)
        if mode not in {b"100644", b"100755"} or kind != b"blob" or ".." in relative.parts:
            raise ValueError("Bundle Sqitch contém entrada não regular")
        total += int(size)
        if total > MAX_BUNDLE:
            raise ValueError("Bundle Sqitch excede o limite")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(git(repo, "cat-file", "blob", oid.decode()))
        if match:
            scripts[match[1]].add(relative.relative_to(match[1]))
    if (
        not (destination / "sqitch.plan").is_file()
        or not scripts["deploy"]
        or not scripts["deploy"] == scripts["verify"] == scripts["revert"]
    ):
        raise ValueError("Bundle Sqitch requer plano e scripts deploy/revert/verify emparelhados")


def run(bundle, stage, service_file, service, database, registry, tag):
    client = bundle / "restricted-psql"
    token = secrets.token_hex(24)
    client.write_text(
        "#!/bin/sh\n"
        'if [ "$#" -eq 1 ] && [ "$1" = "--version" ]; then exec psql --version; fi\n'
        f'exec psql -X -c "\\restrict {token}" "$@"\n'
    )
    client.chmod(0o700)
    config = bundle / "trusted-sqitch.conf"
    config.write_text(
        "[core]\nengine = pg\ntop_dir = .\nplan_file = sqitch.plan\n"
        f'[engine "pg"]\nregistry = {registry}\nclient = "{client}"\n'
        "[user]\nname = PostgreSQL Manager\nemail = postgres-manager@example.invalid\n"
    )
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(bundle),
        "LANG": "C.UTF-8",
        "SQITCH_CONFIG": str(config),
        "PGSERVICEFILE": str(service_file),
        "PGSERVICE": service,
        "PGCONNECT_TIMEOUT": "5",
        "PGOPTIONS": "-c statement_timeout=120000 -c lock_timeout=5000 -c search_path=pg_catalog",
    }
    options = ["--verify", "--mode", "change", "--lock-timeout", "10"] if stage == "deploy" else []
    command = ["sqitch", stage, "--target", f"db:pg:///{database}", "--to", tag, *options]
    result = subprocess.run(command, cwd=bundle, env=env, capture_output=True, timeout=300)
    if result.returncode:
        raise RuntimeError(f"Sqitch {stage} falhou (exit {result.returncode})")
