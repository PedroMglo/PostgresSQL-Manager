"""Inventário dirigido pelo catálogo e comparação sem mutações implícitas."""

from psycopg.rows import tuple_row
from scripts.pgmanager.contracts import digest
from scripts.pgmanager.postgres import Blocked, access_state, defaults, foreign_key_state

from ..adapters.postgres import confirm_instance, connection, secure_transport
from . import KINDS
from .provisioning import build_spec, compile_project


def collect(catalog, instance_id, service, *, require_secure=False):
    instance = catalog.get("instances", instance_id)
    targets = journal_targets(catalog, instance) if catalog.new_only else {}
    effects = {}
    with connection(service) as db:
        if require_secure and not secure_transport(db):
            raise ValueError("A observação exige socket explícito ou TLS verify-full")
        confirm_instance(db, instance)
        if None in targets:
            effects.update(read_effects(db, targets[None]))
        roles = {
            row["name"]: row
            for row in db.execute("""
                SELECT oid, rolname AS name, rolcanlogin AS login, rolsuper,
                       rolcreaterole, rolcreatedb, rolreplication, rolbypassrls,
                       rolinherit, rolconnlimit, rolvaliduntil::text
                FROM pg_roles
                """)
        }
        databases = {
            row["name"]: row
            for row in db.execute("""
                SELECT oid, datname AS name, pg_get_userbyid(datdba) AS owner, datallowconn,
                       datistemplate, datconnlimit, datacl::text,
                       EXISTS (SELECT FROM aclexplode(coalesce(datacl, acldefault('d', datdba)))
                               WHERE grantee = 0) AS public_acl
                FROM pg_database
                """)
        }
        memberships = {}
        for row in db.execute("""
                SELECT r.rolname AS role, m.rolname AS member,
                       pg_get_userbyid(a.grantor) AS grantor,
                       admin_option, inherit_option, set_option
                FROM pg_auth_members a
                JOIN pg_roles r ON r.oid = a.roleid
                JOIN pg_roles m ON m.oid = a.member
                ORDER BY role, member, grantor
                """):
            memberships.setdefault((row["role"], row["member"]), []).append(row)
    observed = {kind: {} for kind in KINDS}
    for entry in catalog.items["roles"].values():
        if entry["instance"] == instance_id:
            observed["role"][entry["id"]] = roles.get(entry["name"])
    for entry in catalog.items["memberships"].values():
        if entry["instance"] == instance_id:
            role = catalog.get("roles", entry["role"])["name"]
            member = catalog.get("roles", entry["member"])["name"]
            observed["membership"][entry["id"]] = memberships.get((role, member))
    for entry in catalog.items["databases"].values():
        if entry["instance"] != instance_id:
            continue
        name = entry["name"]
        found = databases.get(name)
        observed["database"][entry["id"]] = found
        group = {
            kind: [
                item
                for item in catalog.items[KINDS[kind]].values()
                if item["database"] == entry["id"]
            ]
            for kind in ("schema", "extension", "grant", "default_privileges", "foreign_key")
        }
        for kind, entries in group.items():
            observed[kind].update({item["id"]: None for item in entries})
        created = effects.get(("database", entry["id"]))
        owned = found is not None and (
            not catalog.new_only or created == {"oid": found["oid"], "retired": False}
        )
        if owned and found["datallowconn"] and any(group.values()):
            with connection(service, name) as db:
                if require_secure and not secure_transport(db):
                    raise ValueError("A observação exige socket explícito ou TLS verify-full")
                confirm_instance(db, instance, name)
                collect_database(catalog, db, group, observed, roles)
                if name in targets:
                    effects.update(read_effects(db, targets[name]))
    if catalog.new_only:
        observed["provisioned"] = {}
        for (kind, key), recorded in effects.items():
            actual = observed[kind][key]
            oid = actual.get("oid") if isinstance(actual, dict) else None
            observed["provisioned"][f"{kind}/{key}"] = (
                recorded["oid"] == oid and not recorded["retired"]
            )
    return observed


def journal_targets(catalog, instance):
    targets = {}
    for project in catalog.items["projects"].values():
        if project["environment"] != instance["environment"] or "request_project" not in project:
            continue
        requests, identities = compile_project(catalog, project["id"], instance["id"])
        for (kind, key), sha in identities.items():
            spec = requests[sha]["spec"]
            database = spec.get("database")
            if kind == "grant" and spec["target"] == "database":
                database = None
            targets.setdefault(database, {})[sha] = (kind, key)
    return targets


def read_effects(db, targets):
    journal = db.execute("SELECT to_regclass('manager_internal.effects') AS name").fetchone()
    if journal["name"] is None:
        return {}
    return {
        targets[row["sha"]]: {"oid": row["oid"], "retired": row["retired"]}
        for row in db.execute(
            "SELECT sha, oid, retired FROM manager_internal.effects WHERE sha = ANY(%s)",
            (list(targets),),
        )
    }


def collect_database(catalog, db, group, observed, roles):
    for kind, query in (
        (
            "schema",
            """
            SELECT oid, nspname AS name, pg_get_userbyid(nspowner) AS owner, nspacl::text,
                   EXISTS (SELECT FROM aclexplode(nspacl) WHERE grantee = 0) AS public_acl
            FROM pg_namespace
            """,
        ),
        (
            "extension",
            """
            SELECT e.oid, extname AS name, nspname AS schema, extversion AS version,
                   pg_get_userbyid(extowner) AS owner
            FROM pg_extension e JOIN pg_namespace n ON e.extnamespace = n.oid
            """,
        ),
    ):
        current = {row["name"]: row for row in db.execute(query)}
        for entry in group[kind]:
            observed[kind][entry["id"]] = current.get(entry["name"])
    for entry in group["foreign_key"]:
        spec, _ = build_spec(catalog, "foreign_key", entry)
        with db.cursor(row_factory=tuple_row) as cursor:
            try:
                oid, matches = foreign_key_state(cursor, spec)
            except Blocked:
                continue
        if oid is not None:
            observed["foreign_key"][entry["id"]] = {"oid": oid, "matches": matches}
    for entry in group["default_privileges"]:
        spec = {
            "schema": catalog.get("schemas", entry["schema"])["name"],
            "creator": catalog.get("roles", entry["creator"])["name"],
            "grantee": catalog.get("roles", entry["role"])["name"],
            "object_type": entry["object_type"],
            "privilege": entry["privilege"],
        }
        with db.cursor(row_factory=tuple_row) as cursor:
            grants = defaults(cursor, spec)
        observed["default_privileges"][entry["id"]] = grants or None
    for entry in group["grant"]:
        role = catalog.get("roles", entry["role"])["name"]
        if role not in roles:
            continue
        if any(field in entry for field in ("table", "view", "function")):
            spec, _ = build_spec(catalog, "grant", entry)
            with db.cursor(row_factory=tuple_row) as cursor:
                try:
                    oid, grants, effective = access_state(cursor, spec)
                except Blocked:
                    continue
            if effective or grants:
                observed["grant"][entry["id"]] = {
                    "oid": oid,
                    "effective": effective,
                    "direct": [not grantable and by_owner for grantable, by_owner in grants],
                }
            continue
        schema = catalog.get("schemas", entry["schema"])["name"] if "schema" in entry else None
        row = db.execute(
            """
            SELECT coalesce(n.oid, d.oid) AS oid, CASE WHEN n.oid IS NULL AND %s::text IS NULL
                   THEN has_database_privilege(r.oid, d.oid, %s)
                   ELSE has_schema_privilege(r.oid, n.oid, %s) END AS effective,
                   ARRAY(SELECT NOT a.is_grantable AND a.grantor = coalesce(n.nspowner, d.datdba)
                         FROM aclexplode(CASE WHEN %s::text IS NULL THEN d.datacl ELSE n.nspacl END) a
                         WHERE a.grantee = r.oid AND a.privilege_type = %s ORDER BY a.grantor) AS direct
            FROM pg_roles r CROSS JOIN pg_database d
            LEFT JOIN pg_namespace n ON n.nspname = %s
            WHERE r.rolname = %s
              AND d.datname = current_database()
            """,
            (
                schema,
                entry["privilege"],
                entry["privilege"],
                schema,
                entry["privilege"],
                schema,
                role,
            ),
        ).fetchone()
        observed["grant"][entry["id"]] = (
            row if row and (row["effective"] or row["direct"]) else None
        )


def expected_matches(catalog, kind, entry, actual):
    if kind == "role":
        return (
            actual["login"] == entry["login"]
            and (
                "connection_limit" not in entry
                or actual["rolconnlimit"] == entry["connection_limit"]
            )
            and not any(
                actual[key]
                for key in (
                    "rolsuper",
                    "rolcreaterole",
                    "rolcreatedb",
                    "rolreplication",
                    "rolbypassrls",
                )
            )
        )
    if kind in {"schema", "database"}:
        owner = catalog.get("roles", entry["owner"])["name"]
        return (
            actual["owner"] == owner
            and (not catalog.new_only or not actual["public_acl"])
            and (
                kind == "schema"
                or (
                    actual["datallowconn"]
                    and not actual["datistemplate"]
                    and (
                        "connection_limit" not in entry
                        or actual["datconnlimit"] == entry["connection_limit"]
                    )
                )
            )
        )
    if kind == "extension":
        return (
            actual["version"] == entry["version"]
            and actual["schema"] == catalog.get("schemas", entry["schema"])["name"]
        )
    if kind == "membership":
        return len(actual) == 1 and (
            not actual[0]["admin_option"]
            and actual[0]["inherit_option"]
            and not actual[0]["set_option"]
        )
    if kind == "default_privileges":
        return actual == [(False, True)]
    if kind == "foreign_key":
        return actual["matches"]
    return actual["effective"] and actual["direct"] == [True]


def plan(catalog, instance_id, observed, applied):
    rows = []
    for kind, collection in KINDS.items():
        for key, actual in sorted(observed[kind].items()):
            entry = catalog.get(collection, key)
            identity = f"{instance_id}/{kind}/{key}"
            current = {
                "resource": {"kind": kind, "id": key},
                "desired_sha256": digest(entry),
                "observed_sha256": digest(actual),
            }
            previous = applied.get(identity)
            if entry["classification"] == "external":
                status = "external"
            elif catalog.new_only:
                native = observed.get("provisioned", {}).get(f"{kind}/{key}")
                if native is None:
                    status = "missing" if actual is None else "collision"
                elif (
                    native and actual is not None and expected_matches(catalog, kind, entry, actual)
                ):
                    status = "in_sync"
                else:
                    status = "drift"
            elif actual is None:
                status = "missing" if previous is None else "drift"
            elif not expected_matches(catalog, kind, entry, actual):
                status = "drift"
            elif previous is None:
                status = "adoption_required"
            elif any(
                current[field] != previous[field] for field in ("desired_sha256", "observed_sha256")
            ):
                status = "drift"
            else:
                status = "in_sync"
            rows.append({**current, "status": status})
    return {"instance": instance_id, "observed_sha256": digest(observed), "resources": rows}
