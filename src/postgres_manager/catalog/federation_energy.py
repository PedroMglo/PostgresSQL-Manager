"""Verify the reviewed Energy receipt protocol on its authenticated source reader."""

from psycopg import sql
from scripts.pgmanager.contracts import digest

ENERGY_SCHEMA = "telemetry_delivery"
ENERGY_CURSOR_VIEW = "energy_reader_cursor"
ENERGY_VERSION = "1.0.0"
ENERGY_SCOPE_COLUMNS = {"stream_id": "uuid", "environment": "text"}
ENERGY_OUTPUT_COLUMNS = {
    ENERGY_CURSOR_VIEW: dict(
        stream_id="uuid",
        environment="text",
        source_version="text",
        high_sequence="bigint",
        high_receipt_id="uuid",
    ),
    "energy_reader_publications": dict(
        sequence="bigint",
        stream_id="uuid",
        receipt_id="uuid",
        previous_receipt_id="uuid",
        published_at="timestamptz",
        channel_rows="integer",
        observation_rows="integer",
    ),
    "energy_reader_channels": dict(
        receipt_id="uuid",
        id="bigint",
        device_id="bigint",
        metric_code="text",
        withdrawn="boolean",
    ),
    "energy_reader_observations": dict(
        receipt_id="uuid",
        id="bigint",
        device_id="bigint",
        channel_id="bigint",
        channel_source_id="bigint",
        source_code="text",
        source_record_id="bigint",
        metric_code="text",
        unit="text",
        observed_at="timestamptz",
        ingested_at="timestamptz",
        value_numeric="numeric",
        quality="text",
        withdrawn="boolean",
    ),
}
ENERGY_VIEWS = frozenset(ENERGY_OUTPUT_COLUMNS)

ENERGY_ROUTINES = [
    "telemetry_delivery.assert_energy_protocol_ready(uuid,text,text)",
    "telemetry_delivery.energy_stream_permitted(uuid,text,text)",
]


def mapping_columns(interface):
    """Include scope fields in the private mapping, never other origin-only columns."""
    columns = interface["columns"]
    if "energy_scope" not in interface:
        return columns
    return columns + [
        column
        for column in interface.get("origin_only_columns", [])
        if column["name"] in ENERGY_SCOPE_COLUMNS
    ]


def verify_energy_layout(db, binding):
    """Pin installed definitions and verify the two reviewed reader entrypoints."""
    db.execute("SET LOCAL search_path = pg_catalog, pg_temp")
    rows = db.execute(ENERGY_LAYOUT).fetchall()
    if not rows or any(row["owner"] != binding["release_owner_name"] for row in rows):
        raise ValueError("O layout Energy não pertence ao owner de release aprovado")
    layout = sorted([row["kind"], row["identity"], row["definition_sha256"]] for row in rows)
    if digest(layout) != binding["layout_sha256"]:
        raise ValueError("As definições instaladas do protocolo Energy divergem da revisão")

    routines = db.execute(ENERGY_ROUTINE_ACL, (ENERGY_ROUTINES,)).fetchall()
    if len(routines) != len(ENERGY_ROUTINES) or any(
        row["scoped"] is not True or row["owner"] != binding["release_owner_name"]
        for row in routines
    ):
        raise ValueError("As rotinas do leitor Energy não têm a ACL aprovada")
    return [row["oid"] for row in routines]


def verify_energy_stream(db, stream, environment):
    db.execute(
        "SELECT telemetry_delivery.assert_energy_protocol_ready(%s::uuid,%s::text,'reader')",
        (stream, environment),
    )
    verify_energy_cursor(db, sql.Identifier(ENERGY_SCHEMA, ENERGY_CURSOR_VIEW), stream, environment)


def verify_energy_cursor(db, relation, stream, environment):
    rows = db.execute(
        sql.SQL("""
            SELECT stream_id::text AS stream, environment, source_version, high_sequence,
                   high_receipt_id IS NOT NULL AS has_receipt
            FROM {}
            LIMIT 2
        """).format(relation)
    ).fetchall()
    if len(rows) == 1:
        row = rows[0]
        sequence = row["high_sequence"]
        if (
            (row["stream"], row["environment"], row["source_version"])
            == (stream, environment, ENERGY_VERSION)
            and type(sequence) is int
            and sequence >= 0
            and row["has_receipt"] is (sequence > 0)
        ):
            return
    raise ValueError(
        "O leitor federado Energy não vê um cursor coerente no âmbito e versão aprovados"
    )


ENERGY_LAYOUT = """
WITH definitions AS (
    SELECT 'function' AS kind, p.oid::pg_catalog.regprocedure::text AS identity,
           pg_catalog.pg_get_userbyid(p.proowner) AS owner,
           pg_catalog.pg_get_functiondef(p.oid) AS definition
    FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
    WHERE n.nspname = 'telemetry_delivery' AND p.prokind IN ('f', 'p')
    UNION ALL
    SELECT 'view', c.relname::text, pg_catalog.pg_get_userbyid(c.relowner),
           pg_catalog.jsonb_build_array(
               pg_catalog.pg_get_viewdef(c.oid, false),
               ARRAY(SELECT option FROM pg_catalog.unnest(c.reloptions) AS option ORDER BY option)
           )::text
    FROM pg_catalog.pg_class AS c
    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
    WHERE n.nspname = 'telemetry_delivery' AND c.relkind = 'v'
)
SELECT kind, identity, owner,
       pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(definition, 'UTF8')), 'hex')
           AS definition_sha256
FROM definitions
"""

ENERGY_ROUTINE_ACL = """
SELECT p.oid::bigint AS oid, pg_catalog.pg_get_userbyid(p.proowner) AS owner,
       p.prokind = 'f' AND p.prosecdef
       AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
       AND pg_catalog.has_function_privilege(p.oid, 'EXECUTE')
       AND NOT pg_catalog.has_function_privilege(p.oid, 'EXECUTE WITH GRANT OPTION')
       AND NOT EXISTS (
           SELECT FROM pg_catalog.aclexplode(
               coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))
           ) AS acl
           WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
       ) AS scoped
FROM pg_catalog.pg_proc AS p
WHERE p.oid IN (
    SELECT pg_catalog.to_regprocedure(signature)::oid
    FROM pg_catalog.unnest(%s::text[]) AS signature
)
"""
