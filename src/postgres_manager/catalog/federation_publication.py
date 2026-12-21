"""Lease-guarded consumer views over private federation tables."""

from psycopg import sql

LEASE_BODY = """
BEGIN
    IF pg_catalog.statement_timestamp() >= $1 THEN
        RAISE EXCEPTION 'A autorização da interface federada expirou' USING ERRCODE='42501';
    END IF;
    RETURN true;
END
"""


ENERGY_SCOPE_BODY = LEASE_BODY.replace("RETURN true;", "RETURN $2 = $4 AND $3 = $5;")
ENERGY_SCOPE_SIGNATURE = "manager_internal.federation_energy_scope(timestamptz,uuid,text,uuid,text)"


def create_publications(db, interfaces, sources):
    publications = [item for item in interfaces if "publication" in item]
    if not publications:
        return
    readers = {
        reader
        for item in publications
        if "energy_scope" not in item
        for reader in item["publication"]["reader_names"]
    }
    if readers:
        db.execute(LEASE_DDL)
        db.execute(
            "REVOKE ALL ON FUNCTION manager_internal.federation_lease(timestamptz) FROM PUBLIC"
        )
        db.execute(
            sql.SQL(
                "GRANT EXECUTE ON FUNCTION manager_internal.federation_lease(timestamptz) TO {}"
            ).format(sql.SQL(", ").join(sql.Identifier(reader) for reader in sorted(readers)))
        )
    energy_readers = {
        reader
        for item in publications
        if "energy_scope" in item
        for reader in item["publication"]["reader_names"]
    }
    if energy_readers:
        db.execute(ENERGY_SCOPE_DDL)
        db.execute("REVOKE ALL ON FUNCTION " + ENERGY_SCOPE_SIGNATURE + " FROM PUBLIC")
        db.execute(
            sql.SQL("GRANT EXECUTE ON FUNCTION " + ENERGY_SCOPE_SIGNATURE + " TO {}").format(
                sql.SQL(", ").join(sql.Identifier(reader) for reader in sorted(energy_readers))
            )
        )
    for item in publications:
        publication = item["publication"]
        target = sql.Identifier(publication["schema_name"], publication["relation"])
        write_publication(db, item)
        db.execute(
            sql.SQL("ALTER VIEW {} OWNER TO {}").format(
                target, sql.Identifier(sources[item["source"]]["mapping_role_name"])
            )
        )
        db.execute(
            sql.SQL("GRANT SELECT ON {} TO {}").format(
                target,
                sql.SQL(", ").join(
                    sql.Identifier(reader) for reader in publication["reader_names"]
                ),
            )
        )


def write_publication(db, item, *, replace=False):
    publication = item["publication"]
    expiry = sql.Literal(item["expires_at"])
    if energy := item.get("energy_scope"):
        predicate = sql.SQL(
            "manager_internal.federation_energy_scope({}::timestamptz, "
            "src.stream_id, src.environment, {}::uuid, {}::text)"
        ).format(expiry, sql.Literal(energy["stream"]), sql.Literal(energy["environment"]))
    else:
        predicate = sql.SQL("manager_internal.federation_lease({}::timestamptz)").format(expiry)
    db.execute(
        sql.SQL("""
        {} VIEW {} WITH (security_barrier=true, security_invoker=false) AS
        SELECT {} FROM {} AS src WHERE {}
    """).format(
            sql.SQL("CREATE OR REPLACE" if replace else "CREATE"),
            sql.Identifier(publication["schema_name"], publication["relation"]),
            sql.SQL(", ").join(sql.Identifier(column["name"]) for column in item["columns"]),
            sql.Identifier(item["schema_name"], item["relation"]),
            predicate,
        )
    )


def publication_drift(db, interfaces, sources):
    publications = [item for item in interfaces if "publication" in item]
    if not publications:
        return []
    db.execute("SET LOCAL TIME ZONE 'UTC'")
    drift = []
    if any("energy_scope" not in item for item in publications):
        guard = db.execute(LEASE_CHECK, (LEASE_BODY,)).fetchone()
        if guard is None:
            drift.append({"check": "LEASE_GUARD_MISSING"})
        elif not guard["safe"]:
            drift.append({"check": "LEASE_GUARD_MISMATCH"})
    if any("energy_scope" in item for item in publications):
        guard = db.execute(
            ENERGY_SCOPE_CHECK, (ENERGY_SCOPE_BODY, ENERGY_SCOPE_SIGNATURE)
        ).fetchone()
        if guard is None:
            drift.append({"check": "ENERGY_SCOPE_GUARD_MISSING"})
        elif not guard["safe"]:
            drift.append({"check": "ENERGY_SCOPE_GUARD_MISMATCH"})
    for item in publications:
        publication = item["publication"]
        owner = sources[item["source"]]["mapping_role_name"]
        energy = item.get("energy_scope")
        observed = db.execute(
            PUBLICATION_CHECK,
            {
                "schema": publication["schema_name"],
                "relation": publication["relation"],
                "owner": owner,
                "readers": publication["reader_names"],
                "columns": [column["name"] for column in item["columns"]],
                "foreign_schema": item["schema_name"],
                "foreign_relation": item["relation"],
                "expiry": item["expires_at"],
                "energy_stream": energy["stream"] if energy else None,
                "energy_environment": energy["environment"] if energy else None,
                "guard_signature": ENERGY_SCOPE_SIGNATURE
                if energy
                else ("manager_internal.federation_lease(timestamp with time zone)"),
            },
        ).fetchone()
        if observed is None:
            drift.append({"resource": item["id"], "check": "PUBLICATION_MISSING"})
        elif not observed["safe"]:
            drift.append({"resource": item["id"], "check": "PUBLICATION_MISMATCH"})
    return drift


LEASE_DDL = (
    """
CREATE FUNCTION manager_internal.federation_lease(timestamptz) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $lease$"""
    + LEASE_BODY
    + "$lease$"
)

LEASE_CHECK = """
SELECT p.prosrc=%s AND p.provolatile='s' AND NOT p.prosecdef
       AND p.prorettype='boolean'::regtype AND l.lanname='plpgsql'
       AND p.proconfig=ARRAY['search_path=pg_catalog']
       AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner)))
                       WHERE grantee=0) AS safe
FROM pg_proc AS p JOIN pg_language AS l ON l.oid=p.prolang
WHERE p.oid=to_regprocedure('manager_internal.federation_lease(timestamp with time zone)')
"""

ENERGY_SCOPE_DDL = (
    "CREATE FUNCTION " + ENERGY_SCOPE_SIGNATURE + " RETURNS boolean\n"
    "LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog\n"
    "AS $energy_scope$" + ENERGY_SCOPE_BODY + "$energy_scope$"
)

ENERGY_SCOPE_CHECK = """
SELECT p.prosrc=%s AND p.provolatile='s' AND p.proisstrict AND NOT p.prosecdef
       AND NOT p.proleakproof AND p.prorettype='boolean'::regtype AND l.lanname='plpgsql'
       AND p.proconfig=ARRAY['search_path=pg_catalog']
       AND NOT EXISTS (
           SELECT FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner)))
           WHERE grantee=0 OR (grantee<>p.proowner AND is_grantable)
       ) AS safe
FROM pg_proc AS p JOIN pg_language AS l ON l.oid=p.prolang
WHERE p.oid=to_regprocedure(%s::text)
"""


PUBLICATION_CHECK = """
SELECT c.relkind='v' AND pg_get_userbyid(c.relowner)=%(owner)s
       AND c.reloptions @> ARRAY['security_barrier=true', 'security_invoker=false']
       AND CASE WHEN %(energy_stream)s::uuid IS NULL THEN
               regexp_replace(trim(pg_get_viewdef(c.oid, false)), '[[:space:]]+', ' ', 'g')
           ELSE
               replace(replace(
                   regexp_replace(trim(pg_get_viewdef(c.oid, false)), '[[:space:]]+', ' ', 'g'),
                   'src.stream_id', 'stream_id'), 'src.environment', 'environment')
           END
           = format('SELECT %%s FROM %%I.%%I src WHERE %%s;',
                    (SELECT string_agg(quote_ident(col), ', ' ORDER BY ord)
                     FROM unnest(%(columns)s::text[]) WITH ORDINALITY AS cols(col, ord)),
                    %(foreign_schema)s::text, %(foreign_relation)s::text,
                    CASE WHEN %(energy_stream)s::uuid IS NULL THEN
                        format('manager_internal.federation_lease(%%L::timestamp with time zone)',
                               %(expiry)s::timestamptz::text)
                    ELSE
                        format('manager_internal.federation_energy_scope(%%L::timestamp with time zone, stream_id, environment, %%L::uuid, %%L::text)',
                               %(expiry)s::timestamptz::text, %(energy_stream)s::uuid::text,
                               %(energy_environment)s::text)
                    END)
       AND ARRAY(SELECT pg_get_userbyid(grantee)::text FROM aclexplode(c.relacl)
                 WHERE grantee<>c.relowner AND privilege_type='SELECT' AND NOT is_grantable
                 ORDER BY 1) = %(readers)s::text[]
       AND NOT EXISTS (SELECT FROM aclexplode(c.relacl) WHERE grantee<>c.relowner
                       AND (privilege_type<>'SELECT' OR is_grantable OR grantee=0))
       AND NOT EXISTS (SELECT FROM pg_attribute AS a, LATERAL aclexplode(a.attacl) AS acl
                       WHERE a.attrelid=c.oid AND acl.grantee<>c.relowner)
       AND NOT EXISTS (
           SELECT FROM unnest(%(readers)s::text[]) AS expected(role_name)
           JOIN pg_roles AS r ON r.rolname=expected.role_name
           WHERE NOT r.rolcanlogin OR r.rolsuper OR r.rolbypassrls
              OR pg_has_role(r.oid, c.relowner, 'MEMBER')
              OR NOT has_schema_privilege(r.oid, n.oid, 'USAGE')
              OR has_schema_privilege(r.oid, n.oid, 'CREATE')
              OR has_schema_privilege(r.oid, %(foreign_schema)s::text, 'USAGE')
              OR NOT has_function_privilege(r.oid,
                   to_regprocedure(%(guard_signature)s::text),
                   'EXECUTE')
       ) AS safe
FROM pg_class AS c JOIN pg_namespace AS n ON n.oid=c.relnamespace
WHERE n.nspname=%(schema)s AND c.relname=%(relation)s
"""
