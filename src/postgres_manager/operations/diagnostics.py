import shutil
import time

from ..adapters.docker import diagnostic, query
from ..infrastructure.container import inspect
from ..settings import ROOT, STATE
from .backup import backup_status
from .state import now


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
    copy_status = bs.get("independent_copy", "MISSING")
    if copy_status != "VERIFIED":
        issues.append("independent_copy_" + copy_status.lower())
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
