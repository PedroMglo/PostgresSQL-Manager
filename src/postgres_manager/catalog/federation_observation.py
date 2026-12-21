"""Read the local PostgreSQL federation structure without connecting to sources."""

from collections import defaultdict

from scripts.pgmanager.postgres import Blocked

from ..adapters.postgres import confirm_instance, connection, secure_transport
from .federation import federation_plan
from .federation_energy import mapping_columns
from .federation_publication import publication_drift
from .federation_state import effect_scope, make_source_effect, read_source_effects
from .federation_tls import CLIENT_OPTIONS


def observe_federation(catalog, instance_id):
    expected = federation_plan(catalog, instance_id)
    databases = [
        item["name"]
        for item in catalog.items["databases"].values()
        if item["instance"] == instance_id and item.get("purpose") == "federation"
    ]
    if not databases:
        raise ValueError("A instância não tem base de federação declarada")
    database = databases[0]
    with connection(instance_id, database) as db:
        if not secure_transport(db):
            raise ValueError("A observação exige socket explícito ou TLS verify-full")
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        confirm_instance(db, catalog.get("instances", instance_id), database)
        source_states, drift = verify_source_effects(db, expected)
        drift += compare_structure(db, expected, source_states=source_states)
    return {
        "status": "DRIFT" if drift else "STRUCTURE_MATCH",
        "environment": expected["environment"],
        "scope_sha256": expected["scope_sha256"],
        "sources": [
            {"id": source["id"], "state": source_states.get(source["id"], "unverified")}
            for source in expected["sources"]
        ],
        "drift": drift,
    }


def verify_source_effects(db, expected):
    interfaces = defaultdict(list)
    for item in expected["interfaces"]:
        interfaces[item["source"]].append(item)
    effects = defaultdict(list)
    for row in read_source_effects(db):
        effects[row["source"]].append({key: value for key, value in row.items() if key != "source"})
    states, drift = {}, []
    for source in expected["sources"]:
        source_id = source["id"]
        rows = effects.pop(source_id, [])
        if not rows and source_id not in interfaces:
            continue
        if len(rows) != 1:
            check = "SOURCE_EFFECT_MISSING" if not rows else "SOURCE_EFFECT_DUPLICATE"
            drift.append({"resource": source_id, "check": check})
            continue
        observed = rows[0]
        try:
            revision, state = effect_scope(observed, source_id)
            current = make_source_effect(
                db, source, revision, interfaces.get(source_id, []), withdrawn=state == "withdrawn"
            )
        except Blocked:
            current = None
        if current == observed:
            states[source_id] = state
        else:
            drift.append({"resource": source_id, "check": "SOURCE_EFFECT_MISMATCH"})
    if effects:
        drift.append(
            {"check": "UNDECLARED_SOURCE_EFFECTS", "count": sum(map(len, effects.values()))}
        )
    return states, drift


def compare_structure(db, expected, *, source_id=None, source_states=None):
    source_states = source_states or {}
    active = [
        item
        for item in expected["interfaces"]
        if (
            item["source"] == source_id
            if source_id is not None
            else (
                item["status"] == "CANDIDATE"
                or "publication" in item
                or item["source"] in source_states
            )
        )
    ]
    active_source_ids = {item["source"] for item in active}
    sources = {item["id"]: item for item in expected["sources"]}
    expected_servers = {sources[item]["server"] for item in active_source_ids}
    expected_relations = {(item["schema_name"], item["relation"]) for item in active}
    servers = {row["name"]: row for row in db.execute(SERVERS)}
    relations = {(row["schema"], row["name"]): row for row in db.execute(FOREIGN_RELATIONS)}
    if source_id is not None:
        servers = {key: value for key, value in servers.items() if key in expected_servers}
        relations = {
            key: value
            for key, value in relations.items()
            if key in expected_relations or value["server"] in expected_servers
        }
    drift = []

    for source_id in sorted(active_source_ids):
        source = sources[source_id]
        server_options = {"updatable": "false", "truncatable": "false", "sslmode": "verify-full"}
        client_options = list(CLIENT_OPTIONS) if "client_tls" in source else []
        if client_options:
            server_options["sslcertmode"] = "require"
        observed = servers.get(source["server"])
        if observed is None:
            drift.append({"resource": source_id, "check": "SERVER_MISSING"})
        elif (
            observed["wrapper"] != "postgres_fdw"
            or observed["origin_database"] != source["origin_database_name"]
            or observed["options"] != server_options
            or observed.get("client_options", []) != client_options
            or not observed["scoped_options"]
            or not observed["scoped_usage"]
            or observed["mappings"]
            != (
                [[source["mapping_role_name"], source["origin_reader_name"], True]]
                if source_states.get(source_id) != "withdrawn"
                else []
            )
        ):
            drift.append({"resource": source_id, "check": "SERVER_OR_MAPPING_MISMATCH"})

    for item in active:
        observed = relations.get((item["schema_name"], item["relation"]))
        source = sources[item["source"]]
        columns = [[column["name"], column["type"]] for column in mapping_columns(item)]
        if observed is None:
            drift.append({"resource": item["id"], "check": "RELATION_MISSING"})
        elif (
            observed["server"] != source["server"]
            or observed["owner"] != source["mapping_role_name"]
            or observed["columns"] != columns
            or observed["options"]
            != {"schema_name": item["origin_schema_name"], "table_name": item["origin_relation"]}
            or not observed["scoped_relation"]
        ):
            drift.append({"resource": item["id"], "check": "RELATION_MISMATCH"})

    for count, check in (
        (len(servers.keys() - expected_servers), "UNDECLARED_SERVERS"),
        (len(relations.keys() - expected_relations), "UNDECLARED_OR_EXPIRED_RELATIONS"),
        (db.execute(PERSISTED_RELATIONS).fetchone()["count"], "PERSISTED_RELATIONS"),
    ):
        if count:
            drift.append({"check": check, "count": count})
    return drift + publication_drift(db, active, sources)


SERVERS = """
SELECT s.srvname AS name, w.fdwname AS wrapper,
       (SELECT option_value FROM pg_options_to_table(s.srvoptions)
        WHERE option_name = 'dbname') AS origin_database,
       (SELECT jsonb_object_agg(option_name, option_value) FROM pg_options_to_table(s.srvoptions)
        WHERE option_name IN ('sslmode', 'sslcertmode', 'updatable', 'truncatable')) AS options,
       ARRAY(SELECT option_name FROM pg_options_to_table(s.srvoptions)
             WHERE option_name IN ('sslcert', 'sslcertmode', 'sslkey') ORDER BY option_name)
           AS client_options,
       (SELECT array_agg(option_name ORDER BY option_name)
        FROM pg_options_to_table(s.srvoptions)
        WHERE option_name NOT IN ('sslcert', 'sslcertmode', 'sslkey')) =
           ARRAY['dbname', 'host', 'port', 'sslmode', 'sslrootcert', 'truncatable', 'updatable'] AS scoped_options,
       NOT EXISTS (SELECT FROM aclexplode(s.srvacl) WHERE grantee = 0 OR
                   is_grantable AND grantee <> s.srvowner)
       AND NOT EXISTS (SELECT FROM aclexplode(w.fdwacl) WHERE grantee <> w.fdwowner)
       AND NOT EXISTS (
           SELECT FROM aclexplode(s.srvacl) AS a WHERE a.grantee <> s.srvowner AND NOT EXISTS (
               SELECT FROM pg_user_mapping AS m WHERE m.umserver=s.oid AND m.umuser=a.grantee
           )
       ) AS scoped_usage,
       coalesce((SELECT jsonb_agg(jsonb_build_array(
                          pg_get_userbyid(m.umuser),
                          (SELECT option_value FROM pg_options_to_table(m.umoptions)
                           WHERE option_name = 'user'),
                          CASE WHEN m.umuser = 0 THEN false ELSE
                          EXISTS (SELECT FROM pg_roles AS r
                              WHERE r.oid=m.umuser AND NOT r.rolcanlogin AND NOT r.rolsuper)
                          AND NOT EXISTS (SELECT FROM pg_auth_members AS membership
                                          WHERE membership.member=m.umuser)
                          AND has_server_privilege(m.umuser, s.oid, 'USAGE')
                          AND (SELECT array_agg(option_name ORDER BY option_name)
                               FROM pg_options_to_table(m.umoptions)) = ARRAY['password', 'user']
                          END
                       ) ORDER BY m.umuser)
                 FROM pg_user_mapping AS m WHERE m.umserver=s.oid), '[]'::jsonb) AS mappings
FROM pg_foreign_server AS s JOIN pg_foreign_data_wrapper AS w ON w.oid=s.srvfdw
"""

FOREIGN_RELATIONS = """
SELECT n.nspname AS schema, c.relname AS name, s.srvname AS server,
       pg_get_userbyid(c.relowner) AS owner,
       (SELECT jsonb_object_agg(option_name, option_value) FROM pg_options_to_table(f.ftoptions)
        WHERE option_name IN ('schema_name', 'table_name')) AS options,
       (SELECT jsonb_agg(jsonb_build_array(a.attname,
                   CASE WHEN atttypid = 'pg_catalog.timestamptz'::regtype AND atttypmod = -1
                        THEN 'timestamptz' ELSE format_type(atttypid, atttypmod) END)
                   ORDER BY a.attnum)
        FROM pg_attribute AS a WHERE a.attrelid=c.oid AND a.attnum > 0 AND NOT a.attisdropped
       ) AS columns,
       NOT EXISTS (SELECT FROM aclexplode(c.relacl) WHERE grantee <> c.relowner)
       AND NOT EXISTS (SELECT FROM pg_attribute AS a, LATERAL aclexplode(a.attacl) AS acl
                       WHERE a.attrelid=c.oid AND acl.grantee <> c.relowner)
       AND NOT EXISTS (SELECT FROM pg_options_to_table(f.ftoptions)
                       WHERE option_name NOT IN ('schema_name', 'table_name'))
       AND NOT EXISTS (SELECT FROM pg_attribute AS a WHERE a.attrelid=c.oid AND
                       a.attnum > 0 AND NOT a.attisdropped AND a.attfdwoptions IS NOT NULL)
       AS scoped_relation
FROM pg_foreign_table AS f JOIN pg_class AS c ON c.oid=f.ftrelid
JOIN pg_namespace AS n ON n.oid=c.relnamespace JOIN pg_foreign_server AS s ON s.oid=f.ftserver
"""

PERSISTED_RELATIONS = """
SELECT count(*) FROM pg_class AS c JOIN pg_namespace AS n ON n.oid=c.relnamespace
WHERE c.relkind IN ('r', 'p', 'm', 'S') AND left(n.nspname, 3) <> 'pg_'
  AND n.nspname <> 'information_schema'
  AND NOT (n.nspname = 'manager_internal' AND c.relkind = 'r'
           AND c.relname IN ('effects', 'database_stages'))
"""
