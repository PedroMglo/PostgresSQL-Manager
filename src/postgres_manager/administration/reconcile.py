"""Convergência por decisão imutável, dependências e observação nativa."""

from datetime import datetime, timezone

import psycopg

from .contracts import expires, plan
from .postgres import Blocked, Drift


def reconcile(
    postgres, approvals, withdrawals, guard, *, now=None, allow_adoption=False, policy=None
):
    now = now or datetime.now(timezone.utc)
    items = {sha: grant["request"] for sha, grant in approvals.items()}
    ordered = plan(items, policy=policy)
    retired = {}
    states = {}
    deadlines = {}
    for sha in ordered:
        item = items[sha]
        deadlines[sha] = min(
            filter(None, [item.get("expires_at"), *(deadlines[dep] for dep in item["depends_on"])]),
            key=datetime.fromisoformat,
            default=None,
        )
        if sha in withdrawals:
            retired[sha] = "REVOKED"
        elif expires(item, now):
            retired[sha] = "EXPIRED"
        elif any(dep in retired for dep in item["depends_on"]):
            retired[sha] = "DEPENDENCY_RETIRED"

    # A retirada verifica e corta primeiro os grants dependentes.
    for sha in [s for s in reversed(ordered) if s in retired] + [
        s for s in ordered if s not in retired
    ]:
        item = items[sha]
        target = retired.get(sha)
        if not target and any(states[dep]["status"] != "VERIFIED" for dep in item["depends_on"]):
            states[sha] = {"status": "BLOCKED", "pre": "DEPENDENCIES", "post": "SKIPPED"}
            continue
        try:
            guard()
            changed, oid = postgres.apply(
                sha,
                item,
                items,
                retire=bool(target),
                adoption=approvals[sha].get("adoption_sha256"),
                allow_adoption=allow_adoption,
                guard=guard,
            )
            states[sha] = {
                "status": target or "VERIFIED",
                "pre": "PASS",
                "post": "PASS",
                "changed": changed,
                "oid": oid,
            }
            if deadlines[sha] is not None:
                states[sha]["expires_at"] = deadlines[sha]
        except Drift:
            states[sha] = {"status": "DRIFT", "pre": "CHECKED", "post": "MISMATCH"}
        except Blocked:
            states[sha] = {"status": "BLOCKED", "pre": "FAILED", "post": "SKIPPED"}
        except psycopg.Error as error:
            states[sha] = {
                "status": "FAILED",
                "pre": "CHECKED",
                "post": "FAILED",
                "sqlstate": error.sqlstate,
            }
    return states
