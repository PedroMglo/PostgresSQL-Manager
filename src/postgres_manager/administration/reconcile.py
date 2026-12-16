"""Convergência por decisão imutável, dependências e observação nativa."""

import os
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from psycopg.conninfo import conninfo_to_dict

from .contracts import expires, plan
from .github import report
from .postgres import Blocked, Drift, Postgres
from .receipts import payload, preflight_key, sign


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


def reconcile_and_report(
    api,
    policy,
    approvals,
    withdrawals,
    guard,
    revision,
    *,
    expected_role=None,
    allow_adoption=False,
):
    key = Path(os.environ["PGMANAGER_RECEIPT_KEY_FILE"])
    run = os.environ["GITHUB_RUN_ID"]
    if not key.is_file() or key.stat().st_mode & 0o077:
        raise Blocked("A chave de recibos requer ficheiro privado")
    preflight_key(key)
    dsn = os.environ["PGMANAGER_DSN"]
    target = conninfo_to_dict(dsn)
    host = target.get("host", "")
    if (
        not host
        or "," in host
        or (not host.startswith("/") and target.get("sslmode") != "verify-full")
    ):
        raise Blocked("A ligação operacional exige socket Unix explícito ou TLS verify-full")

    guard()
    postgres = Postgres(dsn, os.environ["PGMANAGER_SYSTEM_IDENTIFIER"], expected_role=expected_role)
    try:
        states = reconcile(
            postgres, approvals, withdrawals, guard, allow_adoption=allow_adoption, policy=policy
        )
    finally:
        postgres.close()
    for sha, state in states.items():
        guard()
        proof = None
        if state["status"] == "VERIFIED":
            now = datetime.now(timezone.utc)
            if expires(state, now):
                state = {"status": "BLOCKED", "pre": "EXPIRY", "post": "SKIPPED"}
                states[sha] = state
            else:
                proof = sign(
                    key,
                    payload(
                        sha,
                        approvals[sha],
                        state,
                        policy,
                        revision,
                        run,
                        now,
                        system_identifier=postgres.system_identifier,
                    ),
                )
        report(api, policy, approvals[sha], state, proof)
    return states


def reconciliation_failed(states):
    return any(s["status"] in {"FAILED", "DRIFT", "BLOCKED"} for s in states.values())
