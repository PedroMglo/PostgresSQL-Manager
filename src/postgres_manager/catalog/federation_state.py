"""Read and verify the Manager's local federation effects."""

import re

from scripts.pgmanager.contracts import digest
from scripts.pgmanager.postgres import Blocked


def read_source_effects(db, source_id=None):
    available = db.execute(
        "SELECT to_regclass('manager_internal.effects') IS NOT NULL AS available"
    ).fetchone()["available"]
    if not available:
        return []
    return db.execute(
        """
        SELECT sha, oid, retired, split_part(sha, ':', 2) AS source
        FROM manager_internal.effects
        WHERE split_part(sha, ':', 1) = 'federation-source' AND NOT retired
          AND split_part(sha, ':', 2) = coalesce(%s::text, split_part(sha, ':', 2))
        """,
        (source_id,),
    ).fetchall()


def effect_scope(effect, source_id):
    fields = effect["sha"].split(":")
    if (
        len(fields) != 5
        or fields[:2] != ["federation-source", source_id]
        or fields[3] not in {"active", "withdrawn"}
        or not all(re.fullmatch(r"[0-9a-f]{64}", fields[index]) for index in (2, 4))
    ):
        raise Blocked("O efeito da origem federada é inválido")
    return fields[2], fields[3]


def make_source_effect(db, source, request_sha, interfaces, *, withdrawn=False):
    objects = db.execute(
        """
        WITH server AS (
            SELECT s.oid, pg_get_userbyid(s.srvowner) AS owner,
                   (SELECT jsonb_object_agg(option_name, option_value)
                    FROM pg_options_to_table(s.srvoptions)
                    WHERE option_name IN ('host', 'port', 'sslrootcert', 'sslcert', 'sslcertmode', 'sslkey'))
                   AS endpoint
            FROM pg_foreign_server AS s WHERE s.srvname=%s
        )
        SELECT 'server' AS kind, oid, owner, endpoint FROM server
        UNION ALL SELECT 'mapping', oid, NULL, NULL FROM pg_user_mapping WHERE umserver=(SELECT oid FROM server)
        UNION ALL SELECT 'table', ftrelid, NULL, NULL FROM pg_foreign_table WHERE ftserver=(SELECT oid FROM server)
        ORDER BY kind, oid
        """,
        (source["server"],),
    ).fetchall()
    server = next((row for row in objects if row["kind"] == "server"), None)
    if server is None:
        raise Blocked("O server da origem federada não está registado")
    scoped_interfaces = [item for item in interfaces if item["source"] == source["id"]]
    for item in scoped_interfaces:
        if publication := item.get("publication"):
            actual_oid = db.execute(
                "SELECT to_regclass(format('%%I.%%I', %s::text, %s::text))::oid AS oid",
                (publication["schema_name"], publication["relation"]),
            ).fetchone()["oid"]
            objects.append({"kind": "view", "oid": actual_oid})
    state = "withdrawn" if withdrawn else "active"
    fingerprint = digest(
        {
            "objects": objects,
            "source": source,
            "interfaces": [
                {key: value for key, value in item.items() if key != "status"}
                for item in scoped_interfaces
            ],
        }
    )
    return {
        "sha": f"federation-source:{source['id']}:{request_sha}:{state}:{fingerprint}",
        "oid": server["oid"],
        "retired": False,
    }
