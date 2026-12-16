"""Validação de referências e limites de autoridade do catálogo."""

from scripts.pgmanager.contracts import validate

KINDS = {
    "role": "roles",
    "database": "databases",
    "schema": "schemas",
    "extension": "extensions",
    "membership": "memberships",
    "grant": "grants",
    "default_privileges": "default_privileges",
}
RESERVED = {
    "public",
    "postgres",
    "template0",
    "template1",
    "information_schema",
    "manager_internal",
}


class Catalog:
    def __init__(self, value):
        validate(value, "catalog")
        self.value = value
        self.new_only = value.get("adoption_policy") == "new-only"
        self.items = {}
        for collection in ("instances", "projects", *KINDS.values(), "bindings", "releases"):
            entries = value.get(collection, [])
            self.items[collection] = {entry["id"]: entry for entry in entries}
            if len(self.items[collection]) != len(entries):
                raise ValueError(f"Identificador repetido em {collection}")
        self.check_scopes()
        self.check_names()
        self.check_bindings()
        self.check_memberships()
        self.check_releases()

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
                    ("creator", "roles"),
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
                if collection == "default_privileges":
                    valid = (
                        {"SELECT", "INSERT", "UPDATE", "DELETE", "REFERENCES"}
                        if entry["object_type"] == "tables"
                        else {"SELECT", "USAGE", "UPDATE"}
                    )
                    if entry["creator"] == entry["role"] or entry["privilege"] not in valid:
                        raise ValueError("Default privilege incompatível")
                if collection == "bindings":
                    if entry["manager"] != self.get("schemas", entry["schema"])["object_manager"]:
                        raise ValueError("Binding incompatível com o gestor de objetos do schema")

    def check_names(self):
        keys = {
            "instances": ("system_identifier",),
            "projects": ("environment", "request_project"),
            "roles": ("instance", "name"),
            "databases": ("instance", "name"),
            "schemas": ("database", "name"),
            "extensions": ("database", "name"),
            "memberships": ("role", "member"),
            "grants": ("database", "schema", "role", "privilege"),
            "default_privileges": ("schema", "creator", "role", "object_type", "privilege"),
            "bindings": ("database", "schema", "role", "manager"),
            "releases": ("binding", "tag"),
        }
        for collection, fields in keys.items():
            names = set()
            for item in self.items[collection].values():
                if collection == "projects" and "request_project" not in item:
                    continue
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
        registries = set()
        targets = {binding["schema"] for binding in self.items["bindings"].values()}
        for binding in self.items["bindings"].values():
            if "registry" not in binding:
                if self.new_only and binding["manager"] == "sqitch":
                    raise ValueError("Binding Sqitch requer registry declarado")
                continue
            registry = self.related("schemas", binding["registry"], binding)
            schema = self.get("schemas", binding["schema"])
            if (
                binding["manager"] != "sqitch"
                or registry["database"] != binding["database"]
                or registry["object_manager"] != "sqitch"
                or registry["owner"] != binding["role"]
                or schema["owner"] != binding["role"]
                or registry["id"] in registries | targets
            ):
                raise ValueError("Registry Sqitch fora do âmbito ou partilhado")
            registries.add(registry["id"])

    def check_releases(self):
        for release in self.items["releases"].values():
            binding = self.related("bindings", release["binding"], release)
            instance = self.get("instances", release["instance"])
            project = self.get("projects", release["project"])
            if instance["environment"] != project["environment"] or "registry" not in binding:
                raise ValueError("Release sem binding Sqitch no ambiente declarado")
            if instance["environment"] == "dev":
                if "dev_release" in release:
                    raise ValueError("Release DEV não admite promoção de outra release")
                continue
            dev = self.get("releases", release.get("dev_release"))
            dev_instance = self.get("instances", dev["instance"])
            dev_project = self.get("projects", dev["project"])
            dev_binding = self.get("bindings", dev["binding"])
            if (
                dev_instance["environment"] != "dev"
                or dev_project["repository"] != project["repository"]
                or (
                    "request_project" in project
                    and dev_project.get("request_project") != project["request_project"]
                )
                or self.get("schemas", dev_binding["schema"])["name"]
                != self.get("schemas", binding["schema"])["name"]
                or any(dev[field] != release[field] for field in ("revision", "plan_dir", "tag"))
            ):
                raise ValueError("Promoção PRD sem a mesma release declarada em DEV")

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
