"""Comparação read-only. Uma observação se mantém distinta de uma decisão."""

import psycopg

from .contracts import adoption_fingerprint, digest, request
from .postgres import Blocked, database_info, observe, one


def shadow(dsn, system_identifier, value):
    item = request(value)
    spec = item["spec"]
    target = "postgres" if item["kind"] in ("database", "role", "membership") else spec["database"]
    if item["kind"] == "access" and spec["target"] == "database":
        target = "postgres"
    with (
        psycopg.connect(
            dsn,
            dbname=target,
            autocommit=True,
            connect_timeout=10,
            options="-c search_path=pg_catalog -c statement_timeout=15000 -c lock_timeout=2000",
        ) as db,
        db.transaction(),
    ):
        db.execute("SET TRANSACTION READ ONLY")
        if (
            one(db, "SELECT system_identifier::text FROM pg_control_system()")[0]
            != system_identifier
        ):
            raise Blocked("Inventário: instância diferente da selecionada")
        if item["kind"] == "database":
            row = database_info(db, spec["name"])
            oid = row[0] if row else None
            matched = bool(row and row[1:] == (True, True, spec["connection_limit"], True, "UTF8"))
        else:
            oid, matched = observe(db, item, {}, retired=False)
        sha = digest(item)
        return {
            "version": 1,
            "request_sha256": sha,
            "catalog_oid": oid,
            "match": matched,
            "adoption_sha256": adoption_fingerprint(system_identifier, sha, oid)
            if matched
            and oid is not None
            and item["kind"] in ("database", "schema", "role", "table", "index", "extension")
            else None,
            "mode": "SHADOW_READ_ONLY",
        }
