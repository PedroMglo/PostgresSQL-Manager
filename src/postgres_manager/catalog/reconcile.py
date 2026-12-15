"""Inventário dirigido pelo catálogo e comparação sem mutações implícitas."""

from scripts.pgmanager.contracts import digest

from ..adapters.postgres import confirm_instance, connection
from . import KINDS


def collect(catalog, instance_id, service):
    instance = catalog.get("instances", instance_id)
    with connection(service) as db:
        confirm_instance(db, instance)
        roles = {
            row["name"]: row
            for row in db.execute("""
                SELECT rolname AS name, rolcanlogin AS login, rolsuper,
                       rolcreaterole, rolcreatedb, rolreplication, rolbypassrls,
                       rolinherit, rolconnlimit, rolvaliduntil::text
                FROM pg_roles
                """)
        }
        databases = {
            row["name"]: row
            for row in db.execute("""
                SELECT datname AS name, pg_get_userbyid(datdba) AS owner, datallowconn,
                       datistemplate, datconnlimit, datacl::text
                FROM pg_database
                """)
        }
        memberships = {
            (row["role"], row["member"]): row
            for row in db.execute("""
                SELECT r.rolname AS role, m.rolname AS member,
                       pg_get_userbyid(a.grantor) AS grantor,
                       admin_option, inherit_option, set_option
                FROM pg_auth_members a
                JOIN pg_roles r ON r.oid = a.roleid
                JOIN pg_roles m ON m.oid = a.member
                ORDER BY role, member, grantor
                """)
        }
    observed = {
        "role": {},
        "database": {},
        "schema": {},
        "extension": {},
        "membership": {},
        "grant": {},
    }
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
            for kind in ("schema", "extension", "grant")
        }
        for kind, entries in group.items():
            observed[kind].update({item["id"]: None for item in entries})
        if found is not None and found["datallowconn"] and any(group.values()):
            with connection(service, name) as db:
                confirm_instance(db, instance, name)
                collect_database(catalog, db, group, observed)
    return observed


def collect_database(catalog, db, group, observed):
    for kind, query in (
        (
            "schema",
            """
            SELECT nspname AS name, pg_get_userbyid(nspowner) AS owner, nspacl::text
            FROM pg_namespace
            """,
        ),
        (
            "extension",
            """
            SELECT extname AS name, nspname AS schema, extversion AS version,
                   pg_get_userbyid(extowner) AS owner
            FROM pg_extension e JOIN pg_namespace n ON e.extnamespace = n.oid
            """,
        ),
    ):
        current = {row["name"]: row for row in db.execute(query)}
        for entry in group[kind]:
            observed[kind][entry["id"]] = current.get(entry["name"])
    for entry in group["grant"]:
        role = catalog.get("roles", entry["role"])["name"]
        schema = catalog.get("schemas", entry["schema"])["name"] if "schema" in entry else None
        row = db.execute(
            """
            SELECT CASE WHEN %s::text IS NULL
                   THEN has_database_privilege(r.oid, current_database(), %s)
                   ELSE has_schema_privilege(r.oid, n.oid, %s)
                   END AS effective
            FROM pg_roles r LEFT JOIN pg_namespace n ON n.nspname = %s
            WHERE r.rolname = %s
            """,
            (schema, entry["privilege"], entry["privilege"], schema, role),
        ).fetchone()
        observed["grant"][entry["id"]] = row if row and row["effective"] else None


def expected_matches(catalog, kind, entry, actual):
    if kind == "role":
        return actual["login"] == entry["login"] and not any(
            actual[key]
            for key in (
                "rolsuper",
                "rolcreaterole",
                "rolcreatedb",
                "rolreplication",
                "rolbypassrls",
            )
        )
    if kind in {"schema", "database"}:
        owner = catalog.get("roles", entry["owner"])["name"]
        return actual["owner"] == owner and (
            kind == "schema" or (actual["datallowconn"] and not actual["datistemplate"])
        )
    if kind == "extension":
        return (
            actual["version"] == entry["version"]
            and actual["schema"] == catalog.get("schemas", entry["schema"])["name"]
        )
    if kind == "membership":
        return not actual["admin_option"] and actual["inherit_option"] and actual["set_option"]
    return actual["effective"]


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
