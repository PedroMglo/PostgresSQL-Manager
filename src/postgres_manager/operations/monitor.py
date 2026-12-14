"""Recolha leve, alertas locais com deduplicação e comparação de deadlocks."""

import json
import os
import subprocess

from ..adapters.docker import diagnostic
from ..settings import STATE
from .diagnostics import doctor
from .state import atomic_json, now, private_dir


def main():
    os.umask(0o077)
    private_dir(STATE)
    try:
        result = doctor()
        previous = STATE / "last-monitor.json"
        old = json.loads(previous.read_text()) if previous.exists() else {}
        if result["metrics"]["deadlocks"] > old.get("deadlocks", result["metrics"]["deadlocks"]):
            result["issues"].append("deadlocks_increased")
        offsite = STATE / "last-offsite.json"
        if not offsite.exists() or json.loads(offsite.read_text())["archive"] != result[
            "backup"
        ].get("archive"):
            result["issues"].append("independent_copy_missing")
        for db in diagnostic("databases"):
            if db["xid_age"] > 1000000000:
                result["issues"].append("transaction_id_age_high")
            if db["datallowconn"] and not db["datistemplate"]:
                for table in diagnostic("maintenance", db["datname"]):
                    if table["n_dead_tup"] > max(1000, table["n_live_tup"] * 0.25):
                        result["issues"].append("autovacuum_review_required")
        result["issues"] = sorted(set(result["issues"]))
        history_path = STATE / "metrics-history.json"
        history = json.loads(history_path.read_text()) if history_path.exists() else []
        history.append(
            {
                "at": now(),
                **{
                    k: v
                    for k, v in result["metrics"].items()
                    if k not in ("io", "wal", "checkpoints")
                },
            }
        )
        atomic_json(history_path, history[-672:])
        atomic_json(
            previous,
            {
                "at": now(),
                "deadlocks": result["metrics"]["deadlocks"],
                "issues": result["issues"],
            },
        )
        if result["issues"] != old.get("issues", []) and result["issues"]:
            subprocess.run(
                [
                    "notify-send",
                    "-u",
                    "critical",
                    "PostgreSQL: atenção",
                    ", ".join(result["issues"]),
                ],
                check=False,
                timeout=10,
            )
        print(json.dumps(result, indent=2))
        return 2 if result["issues"] else 0
    except Exception:
        # A indisponibilidade tem de gerar saída não zero, sem dados de subprocessos.
        print(json.dumps({"status": "ERROR", "reason": "PostgreSQL ou recolha indisponível"}))
        subprocess.run(
            [
                "notify-send",
                "-u",
                "critical",
                "PostgreSQL indisponível",
                "Consultar postgresctl health e journald.",
            ],
            check=False,
            timeout=10,
        )
        return 1
