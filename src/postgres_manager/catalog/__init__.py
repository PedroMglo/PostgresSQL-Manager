"""Validação de referências e limites de autoridade do catálogo."""

from scripts.pgmanager.contracts import reference_system_identifier_sha256, validate

from .federation import validate_federation

KINDS = {
    "role": "roles",
    "database": "databases",
    "schema": "schemas",
    "extension": "extensions",
    "membership": "memberships",
    "grant": "grants",
    "default_privileges": "default_privileges",
    "foreign_key": "foreign_keys",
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
        for collection in (
            "instances",
            "projects",
            *KINDS.values(),
            "bindings",
            "releases",
            "federation_sources",
            "federation_interfaces",
        ):
            entries = value.get(collection, [])
            self.items[collection] = {entry["id"]: entry for entry in entries}
            if len(self.items[collection]) != len(entries):
                raise ValueError(f"Identificador repetido em {collection}")
        self.check_scopes()
        self.check_names()
        self.check_bindings()
        self.check_memberships()
        self.check_releases()
        validate_federation(self)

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
                    if field not in entry:
                        continue
                    if (
                        collection == "schemas"
                        and field == "owner"
                        and entry.get("purpose") in {"managed", "extension"}
                    ):
                        owner = self.get("roles", entry["owner"])
                        if (
                            owner["instance"] == instance["id"]
                            and owner["classification"] == "external"
                        ):
                            continue
                    self.related(referenced, entry[field], entry)
                if (
                    "schema" in entry
                    and self.get("schemas", entry["schema"])["database"] != entry["database"]
                ):
                    raise ValueError("Schema fora da base declarada")
                if collection == "foreign_keys":
                    source = self.get("schemas", entry["schema"])
                    target = self.related("schemas", entry["referenced_schema"], entry)
                    if (
                        target["database"] != entry["database"]
                        or any(schema.get("purpose") != "consumer" for schema in (source, target))
                        or len(entry["columns"]) != len(entry["referenced_columns"])
                    ):
                        raise ValueError(
                            "FK requer colunas correspondentes e schemas consumer na mesma base"
                        )
                if entry.get("classification") == "reference":
                    if collection not in {"databases", "schemas"}:
                        raise ValueError("Referência fora dos pais admitidos")
                    owner = self.get("roles", entry["owner"])
                    if (
                        owner["classification"] != "external"
                        or owner["name"] != entry["reference"]["owner"]
                        or entry["reference"]["system_identifier_sha256"]
                        != reference_system_identifier_sha256(instance["system_identifier"])
                    ):
                        raise ValueError("Referência diverge da identidade física ou owner externo")
                if (
                    "database" in entry
                    and self.get("databases", entry["database"])["classification"] == "reference"
                    and entry.get("classification") == "manager"
                ):
                    if collection != "grants":
                        raise ValueError("Pais referidos não permitem recursos geridos graváveis")
                    reader = self.get("roles", entry["role"])
                    if reader["classification"] != "manager" or not reader["login"]:
                        raise ValueError("Reader referido exige role LOGIN gerida")
                    if "schema" not in entry:
                        allowed_reference = entry["privilege"] == "CONNECT"
                    else:
                        parent = self.get("schemas", entry["schema"])
                        allowed_reference = parent["classification"] == "reference" and (
                            (
                                entry["privilege"] == "USAGE"
                                and not any(
                                    k in entry for k in ("view", "table", "column", "function")
                                )
                            )
                            or (
                                entry["privilege"] == "SELECT"
                                and "view" in entry
                                and entry["view"]
                                in {v["name"] for v in parent["reference"]["views"]}
                            )
                        )
                    if not allowed_reference:
                        raise ValueError("Grant fora da allowlist read-only dos pais referidos")
                if collection == "grants":
                    if any(field in entry for field in ("table", "view", "function")):
                        schema = self.get("schemas", entry["schema"])
                        if schema.get("purpose") != "consumer":
                            raise ValueError("Grant sobre objeto requer schema consumer")
                        if entry.get("table") == "_dlt_loads":
                            if schema["object_manager"] != "dlt" or "column" in entry:
                                raise ValueError(
                                    "Grant de _dlt_loads exige a tabela num schema gerido por dlt"
                                )
                            allowed = {"SELECT"}
                        elif "function" in entry:
                            allowed = {"EXECUTE"}
                        elif "column" in entry:
                            allowed = {"SELECT"}
                            if schema["name"] != "audit":
                                allowed.add("UPDATE")
                        elif "table" in entry:
                            allowed = {"SELECT", "INSERT"}
                            if schema["name"] != "audit":
                                allowed.update(("UPDATE", "DELETE"))
                        else:
                            allowed = {"SELECT"}
                    elif "schema" in entry:
                        allowed = {"USAGE", "CREATE"}
                    else:
                        allowed = {"CONNECT", "TEMPORARY"}
                    if entry["privilege"] not in allowed:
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
            "grants": (
                "database",
                "schema",
                "table",
                "column",
                "view",
                "function",
                "argument_types",
                "role",
                "privilege",
            ),
            "default_privileges": ("schema", "creator", "role", "object_type", "privilege"),
            "bindings": ("database", "schema", "role", "manager"),
            "releases": ("binding", "plan_dir", "tag"),
            "foreign_keys": ("database", "schema", "table", "name"),
        }
        for collection, fields in keys.items():
            names = set()
            for item in self.items[collection].values():
                if collection == "projects" and "request_project" not in item:
                    continue
                identity = tuple(
                    tuple(item[field])
                    if field == "argument_types" and field in item
                    else item.get(field)
                    for field in fields
                )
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

    def binding_schema_names(self, binding):
        schemas = [binding["schema"], *binding.get("additional_schemas", [])]
        return sorted(self.get("schemas", schema)["name"] for schema in schemas)

    def check_bindings(self):
        sqitch = [
            binding for binding in self.items["bindings"].values() if binding["manager"] == "sqitch"
        ]
        targets = [
            schema
            for binding in sqitch
            for schema in [binding["schema"], *binding.get("additional_schemas", [])]
        ]
        if len(set(targets)) != len(targets) or len({binding["role"] for binding in sqitch}) != len(
            sqitch
        ):
            raise ValueError("Cada binding Sqitch requer uma role e schemas exclusivos")
        occupied = set(targets) | {binding["schema"] for binding in self.items["bindings"].values()}
        for binding in self.items["bindings"].values():
            additional = binding.get("additional_schemas", [])
            if "managed_plan" in binding and (
                binding["manager"] != "sqitch"
                or "registry" not in binding
                or additional
                or self.get("schemas", binding["schema"])["name"] != "audit"
            ):
                raise ValueError("Plano domain-audit exige um binding exclusivo para audit")
            if additional and (binding["manager"] != "sqitch" or "registry" not in binding):
                raise ValueError("Schemas adicionais requerem binding Sqitch com registry")
            if "registry" not in binding:
                if self.new_only and binding["manager"] == "sqitch":
                    raise ValueError("Binding Sqitch requer registry declarado")
                continue
            if binding["manager"] != "sqitch" or binding["registry"] in occupied:
                raise ValueError("Registry Sqitch fora do âmbito ou partilhado")
            for schema_id in [binding["schema"], binding["registry"], *additional]:
                schema = self.related("schemas", schema_id, binding)
                if (
                    schema["database"] != binding["database"]
                    or schema["object_manager"] != "sqitch"
                    or schema["owner"] != binding["role"]
                    or schema["name"] in RESERVED
                    or schema["name"].startswith("pg_")
                ):
                    raise ValueError("Schema Sqitch fora da base ou da role do binding")
            occupied.add(binding["registry"])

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
                or self.binding_schema_names(dev_binding) != self.binding_schema_names(binding)
                or dev_binding.get("managed_plan") != binding.get("managed_plan")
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
