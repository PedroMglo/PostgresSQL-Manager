"""Verify the source side of a federation plan before an approved deployment."""

from ..adapters.postgres import confirm_instance, connection, secure_transport
from ..operations.authority import private_input
from .federation import federation_plan
from .federation_energy import verify_energy_layout, verify_energy_stream


def probe_federation(catalog, instance_id, *, check_binding=None, source_id=None):
    expected = federation_plan(catalog, instance_id)
    interfaces = {}
    for item in expected["interfaces"]:
        if (source_id is None or item["source"] == source_id) and (
            item["status"] == "CANDIDATE" or "publication" in item
        ):
            interfaces.setdefault(item["source"], []).append(item)
    interfaces = {
        source: items
        for source, items in interfaces.items()
        if any(item["status"] == "CANDIDATE" for item in items)
    }
    if not interfaces:
        return {
            "status": "BLOCKED",
            "environment": expected["environment"],
            "scope_sha256": expected["scope_sha256"],
            "checks": [{"status": "BLOCKED", "check": "NO_ACTIVE_INTERFACES"}],
        }

    private_input("PGSERVICEFILE")
    instance = catalog.get("instances", instance_id)
    checks = []
    for source in expected["sources"]:
        approved = interfaces.get(source["id"])
        if not approved:
            continue
        try:
            with connection(source["endpoint_ref"], source["origin_database_name"]) as db:
                if not secure_transport(db) or not db.pgconn.ssl_in_use:
                    raise ValueError("A origem federada exige TLS verify-full")
                db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                actual = confirm_instance(db, instance, source["origin_database_name"])
                approved_schemas = sorted({item["origin_schema_name"] for item in approved})
                if actual["role"] != source["origin_reader_name"]:
                    raise ValueError("A sessão não é do leitor remoto autorizado em leitura")
                energy = source.get("energy_feed")
                if energy and check_binding is None:
                    raise ValueError("A prova Energy exige o verificador de material mTLS aprovado")
                if check_binding is not None:
                    check_binding(source, db)
                routines = verify_energy_layout(db, energy) if energy else []
                privileges = db.execute(READER_SCOPE, (approved_schemas, routines)).fetchone()
                if not privileges or privileges["scoped"] is not True:
                    raise ValueError("A sessão não é do leitor remoto autorizado em leitura")
                actual_acl = source_interfaces(db)
                if actual_acl != expected_interfaces(approved):
                    raise ValueError("As relações ou colunas acessíveis divergem da allowlist")
                if energy:
                    verify_energy_stream(db, energy["stream"], expected["environment"])
        except (ValueError, RuntimeError) as error:
            checks.append({"source": source["id"], "status": "BLOCKED", "check": str(error)})
        else:
            checks.append({"source": source["id"], "status": "PASS", "interfaces": len(approved)})
    return {
        "status": "PASS" if all(check["status"] == "PASS" for check in checks) else "BLOCKED",
        "environment": expected["environment"],
        "scope_sha256": expected["scope_sha256"],
        "checks": checks,
    }


def expected_interfaces(interfaces):
    return {
        (interface["origin_schema_name"], interface["origin_relation"]): {
            column["name"]: column["type"]
            for column in interface["columns"] + interface.get("origin_only_columns", [])
        }
        for interface in interfaces
    }


def source_interfaces(db):
    actual = {}
    for item in db.execute(SOURCE_COLUMNS):
        if item["kind"] == "f":
            raise ValueError("A origem expõe uma foreign table encadeada")
        actual.setdefault((item["schema"], item["relation"]), {})[item["column"]] = item["type"]
    return actual


READER_SCOPE = """
WITH current_role_state AS (SELECT * FROM pg_roles WHERE rolname=current_user),
     business_namespaces AS (
         SELECT oid, nspname FROM pg_namespace WHERE nspname <> 'information_schema'
           AND left(nspname, 3) <> 'pg_'
     )
SELECT current_user = session_user AND rolcanlogin IS TRUE
       AND rolsuper IS FALSE AND rolcreaterole IS FALSE AND rolcreatedb IS FALSE
       AND rolreplication IS FALSE AND rolbypassrls IS FALSE
       AND current_setting('transaction_read_only') = 'on'
       AND has_database_privilege(current_user, current_database(), 'CONNECT')
       AND NOT EXISTS (
           SELECT FROM pg_database AS d
           WHERE d.datallowconn AND (
               d.datdba = current_role_state.oid
               OR has_database_privilege(current_user, d.oid,
                                         'CREATE, CONNECT WITH GRANT OPTION')
               OR CASE WHEN d.datname = current_database()
                       THEN has_database_privilege(current_user, d.oid, 'TEMPORARY')
                       ELSE has_database_privilege(current_user, d.oid, 'CONNECT') END
           )
       )
       AND NOT EXISTS (SELECT FROM pg_auth_members AS membership
                       WHERE membership.member=current_role_state.oid)
       AND NOT EXISTS (
           SELECT FROM business_namespaces AS n
           WHERE has_schema_privilege(n.oid, 'CREATE, USAGE WITH GRANT OPTION')
               OR (has_schema_privilege(n.oid, 'USAGE') AND NOT (n.nspname = ANY(%s::name[])))
       )
       AND NOT EXISTS (
           SELECT FROM pg_class AS c JOIN business_namespaces AS n ON n.oid=c.relnamespace
           WHERE c.relowner=current_role_state.oid OR CASE
               WHEN c.relkind IN ('r', 'p', 'v', 'm', 'f') THEN
                   has_table_privilege(c.oid, 'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                   OR has_any_column_privilege(c.oid, 'INSERT,UPDATE,REFERENCES')
                   OR has_any_column_privilege(c.oid, 'SELECT WITH GRANT OPTION')
               WHEN c.relkind = 'S' THEN has_sequence_privilege(c.oid, 'SELECT,USAGE,UPDATE')
               ELSE false
           END
       )
       AND NOT EXISTS (
           SELECT FROM pg_proc AS p JOIN business_namespaces AS n ON n.oid=p.pronamespace
           WHERE p.prosecdef AND has_schema_privilege(n.oid, 'USAGE')
             AND has_function_privilege(p.oid, 'EXECUTE')
             AND NOT (p.oid = ANY(%s::oid[]))
       ) AS scoped
FROM current_role_state
"""

SOURCE_COLUMNS = """
SELECT n.nspname AS schema, c.relname AS relation, c.relkind AS kind, a.attname AS column,
       CASE WHEN atttypid = 'pg_catalog.timestamptz'::regtype AND atttypmod = -1
            THEN 'timestamptz' ELSE format_type(atttypid, atttypmod) END AS type
FROM pg_class AS c JOIN pg_namespace AS n ON n.oid=c.relnamespace
JOIN pg_attribute AS a ON a.attrelid=c.oid
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND a.attnum > 0 AND NOT a.attisdropped
  AND n.nspname <> 'information_schema' AND left(n.nspname, 3) <> 'pg_'
  AND has_schema_privilege(n.oid, 'USAGE') AND has_column_privilege(c.oid, a.attnum, 'SELECT')
"""
