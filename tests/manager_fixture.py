"""Contratos sintéticos comuns a exemplos e ensaios."""


def item(kind, identifier, spec, *parents, project="demo", expires_at=None):
    value = {
        "version": 1,
        "kind": kind,
        "id": identifier,
        "project": project,
        "operation": {
            "access": "grant",
            "default_privileges": "grant",
            "membership": "grant",
            "migration": "add_column",
        }.get(kind, "create"),
        "depends_on": list(parents),
        "spec": spec,
    }
    if expires_at:
        value["expires_at"] = expires_at
    return value


def fixture(digest):
    items = {}

    def add(kind, id_, spec, *dependencies, project="demo", expires_at=None):
        value = item(
            kind,
            id_,
            spec,
            *(digest(items[key]) for key in dependencies),
            project=project,
            expires_at=expires_at,
        )
        items[id_] = value

    db = {"database": "demo__data"}
    managed = db | {"schema": "managed"}
    consumer = db | {"schema": "consumer"}
    add("database", "data", {"name": db["database"], "connection_limit": 30})
    add("role", "writer", {"name": "demo__writer", "login": True})
    add("role", "reader", {"name": "demo__reader", "login": True})
    add("role", "readers", {"name": "demo__readers", "login": False})
    add("schema", "managed", managed | {"purpose": "managed"}, "data")
    add("schema", "consumer", consumer | {"purpose": "consumer"}, "data")
    add("schema", "extensions", db | {"schema": "extensions", "purpose": "extension"}, "data")
    add(
        "table",
        "events",
        managed
        | {
            "name": "events",
            "columns": [
                {"name": "id", "type": "bigint", "nullable": False},
                {"name": "created", "type": "timestamptz", "nullable": True},
            ],
        },
        "data",
        "managed",
    )
    add(
        "index",
        "events_unique",
        managed | {"name": "events_unique", "table": "events", "columns": ["id"], "unique": True},
        "data",
        "managed",
        "events",
    )
    add(
        "migration",
        "event_note",
        managed | {"table": "events", "column": {"name": "note", "type": "text", "nullable": True}},
        "data",
        "managed",
        "events",
    )
    add(
        "extension",
        "hstore",
        db | {"schema": "extensions", "name": "hstore", "version": "1.8"},
        "data",
        "extensions",
    )
    add(
        "membership",
        "reader_member",
        {"group": "demo__readers", "member": "demo__reader"},
        "reader",
        "readers",
    )
    add(
        "access",
        "writer_connect",
        db | {"target": "database", "grantee": "demo__writer", "privilege": "CONNECT"},
        "data",
        "writer",
    )
    add(
        "access",
        "reader_connect",
        db | {"target": "database", "grantee": "demo__readers", "privilege": "CONNECT"},
        "data",
        "readers",
        expires_at="2035-01-02T00:00:00Z",
    )
    add(
        "access",
        "writer_create",
        consumer | {"target": "schema", "grantee": "demo__writer", "privilege": "CREATE"},
        "data",
        "consumer",
        "writer",
    )
    add(
        "access",
        "writer_usage",
        consumer | {"target": "schema", "grantee": "demo__writer", "privilege": "USAGE"},
        "data",
        "consumer",
        "writer",
    )
    add(
        "access",
        "reader_usage",
        consumer | {"target": "schema", "grantee": "demo__readers", "privilege": "USAGE"},
        "data",
        "consumer",
        "readers",
    )
    add(
        "access",
        "reader_managed",
        managed | {"target": "schema", "grantee": "demo__readers", "privilege": "USAGE"},
        "data",
        "managed",
        "readers",
    )
    add(
        "access",
        "reader_events",
        managed
        | {"target": "table", "name": "events", "grantee": "demo__readers", "privilege": "SELECT"},
        "data",
        "managed",
        "events",
        "readers",
    )
    add(
        "default_privileges",
        "future_tables",
        consumer
        | {
            "creator": "demo__writer",
            "grantee": "demo__readers",
            "object_type": "tables",
            "privilege": "SELECT",
        },
        "data",
        "consumer",
        "writer",
        "readers",
    )
    add("database", "other_data", {"name": "other__data", "connection_limit": 10}, project="other")
    add("role", "other_user", {"name": "other__writer", "login": True}, project="other")
    add(
        "schema",
        "other_consumer",
        {"database": "other__data", "schema": "consumer", "purpose": "consumer"},
        "other_data",
        project="other",
    )
    add(
        "access",
        "other_connect",
        {
            "database": "other__data",
            "target": "database",
            "grantee": "other__writer",
            "privilege": "CONNECT",
        },
        "other_data",
        "other_user",
        project="other",
    )
    add(
        "access",
        "other_create",
        {
            "database": "other__data",
            "schema": "consumer",
            "target": "schema",
            "grantee": "other__writer",
            "privilege": "CREATE",
        },
        "other_data",
        "other_consumer",
        "other_user",
        project="other",
    )
    add(
        "access",
        "other_usage",
        {
            "database": "other__data",
            "schema": "consumer",
            "target": "schema",
            "grantee": "other__writer",
            "privilege": "USAGE",
        },
        "other_data",
        "other_consumer",
        "other_user",
        project="other",
    )
    return items
