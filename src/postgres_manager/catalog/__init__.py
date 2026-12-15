"""Validação de referências e limites de autoridade do catálogo."""

from scripts.pgmanager.contracts import validate

KINDS = {
    "role": "roles",
    "database": "databases",
    "schema": "schemas",
    "extension": "extensions",
    "membership": "memberships",
    "grant": "grants",
}
RESERVED = {"public", "postgres", "template0", "template1", "information_schema"}


class Catalog:
    def __init__(self, value):
        validate(value, "catalog")
        self.value = value
        self.items = {}
        for collection, entries in value.items():
            if collection == "contract":
                continue
            self.items[collection] = {entry["id"]: entry for entry in entries}
            if len(self.items[collection]) != len(entries):
                raise ValueError(f"Identificador repetido em {collection}")
        self.check_scopes()
        self.check_names()
        self.check_bindings()
        self.check_memberships()

    def get(self, collection, identity):
        try:
            return self.items[collection][identity]
        except KeyError:
            raise ValueError(f"Referência ausente em {collection}") from None

    def related(self, collection, identity, scope):
        item = self.get(collection, identity)
        if any(item[field] != scope[field] for field in ("instance", "project")):
            raise ValueError("Referência entre instâncias ou projetos")
        return item

    def check_scopes(self):
        for collection in (*KINDS.values(), "bindings"):
            for entry in self.items[collection].values():
                project = self.get("projects", entry["project"])
                instance = self.get("instances", entry["instance"])
                if project["environment"] != instance["environment"]:
                    raise ValueError("Projeto e instância pertencem a ambientes diferentes")
                for field, referenced in (
                    ("owner", "roles"),
                    ("role", "roles"),
                    ("member", "roles"),
                    ("database", "databases"),
                    ("schema", "schemas"),
                ):
                    if field in entry:
                        self.related(referenced, entry[field], entry)
                if (
                    "schema" in entry
                    and self.get("schemas", entry["schema"])["database"] != entry["database"]
                ):
                    raise ValueError("Schema fora da base declarada")
                if collection == "grants":
                    is_schema = "schema" in entry
                    if is_schema != (entry["privilege"] in {"USAGE", "CREATE"}):
                        raise ValueError("Privilégio não permitido no tipo de recurso")
                if collection == "bindings":
                    if entry["manager"] != self.get("schemas", entry["schema"])["object_manager"]:
                        raise ValueError("Binding incompatível com o gestor de objetos do schema")

    def check_names(self):
        keys = {
            "instances": ("system_identifier",),
            "roles": ("instance", "name"),
            "databases": ("instance", "name"),
            "schemas": ("database", "name"),
            "extensions": ("database", "name"),
            "memberships": ("role", "member"),
            "grants": ("database", "schema", "role", "privilege"),
            "bindings": ("database", "schema", "role", "manager"),
        }
        for collection, fields in keys.items():
            names = set()
            for item in self.items[collection].values():
                identity = tuple(item.get(field) for field in fields)
                if identity in names:
                    raise ValueError(f"Identidade física repetida em {collection}")
                names.add(identity)
                if item.get("classification") == "manager" and collection in {
                    "roles",
                    "databases",
                    "schemas",
                }:
                    name = item["name"]
                    if name in RESERVED or name.startswith("pg_"):
                        raise ValueError("Nome reservado para recurso gerido")

    def check_bindings(self):
        sqitch = [b for b in self.items["bindings"].values() if b["manager"] == "sqitch"]
        for field in ("schema", "role"):
            if len({item[field] for item in sqitch}) != len(sqitch):
                raise ValueError("Cada binding Sqitch requer uma role e um schema exclusivos")

    def check_memberships(self):
        members = {}
        for entry in self.items["memberships"].values():
            members.setdefault(entry["member"], set()).add(entry["role"])
        remaining = set(self.items["roles"])
        while remaining:
            ready = {role for role in remaining if not (members.get(role, set()) & remaining)}
            if not ready:
                raise ValueError("Ciclo de memberships")
            remaining -= ready
