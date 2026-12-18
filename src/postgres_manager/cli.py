"""Operação explícita do PostgreSQL Docker; consultas sem texto SQL de clientes."""

import argparse
import json
import os
import subprocess
import sys

from .adapters.docker import diagnostic, query
from .infrastructure.container import inspect
from .operations.backup import backup, backup_status, init_backup, sync_offsite
from .operations.bootstrap import bootstrap_cluster
from .operations.diagnostics import doctor, health, inventory
from .operations.recovery import restore_test
from .operations.state import atomic_json, now, operation_lock
from .settings import ROOT, STATE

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


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Consultas em leitura. Backup, restauro de teste e bootstrap têm execução local explícita.",
    )
    parser.add_argument(
        "command",
        choices=READ_ONLY
        + ["bootstrap-cluster", "init-backup", "backup", "restore-test", "sync-offsite"],
    )
    parser.add_argument("--json", action="store_true", help="JSON estável para automação")
    parser.add_argument("--database", default="postgres", help="Base para diagnósticos locais")
    parser.add_argument("--archive", help="Arquivo cifrado para restore-test (omissão: último)")
    parser.add_argument(
        "--verify-offsite",
        action="store_true",
        help="Reler e comparar os hashes dos dois arquivos em backup-status",
    )
    parser.add_argument(
        "--expected-source",
        nargs=2,
        metavar=("SYSTEM_IDENTIFIER", "MAJOR"),
        help="Origem PostgreSQL exigida para backup ou restore-test",
    )
    parser.add_argument(
        "--restore-image", help="Image ID local imutável para ensaio de atualização"
    )
    parser.add_argument("--bootstrap-image", help="Image ID local imutável para inicializar PG18")
    parser.add_argument("--bootstrap-environment", choices=("dev", "prd"))
    args = parser.parse_args()
    try:
        c = args.command
        if args.verify_offsite and c != "backup-status":
            parser.error("--verify-offsite exige backup-status")
        expected_source = None
        if args.expected_source:
            if c not in {"backup", "restore-test"}:
                parser.error("--expected-source exige backup ou restore-test")
            system_identifier, major = args.expected_source
            expected_source = {"system_identifier": system_identifier, "major": int(major)}
        if c == "bootstrap-cluster":
            obj = bootstrap_cluster(
                os.environ.get("POSTGRES_WORKLOAD_ROOT"),
                args.bootstrap_image,
                args.bootstrap_environment,
            )
        elif c in ("init-backup", "backup", "restore-test", "sync-offsite"):
            with operation_lock():
                if c == "init-backup":
                    obj = init_backup()
                elif c == "sync-offsite":
                    obj = sync_offsite()
                elif c == "restore-test":
                    obj = restore_test(
                        args.archive, args.restore_image, expected_source=expected_source
                    )
                else:
                    try:
                        obj = backup(expected_source)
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
            obj = backup_status(verify_offsite=args.verify_offsite)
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
