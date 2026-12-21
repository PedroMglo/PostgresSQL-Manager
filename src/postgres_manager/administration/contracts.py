"""Contratos v1 e plano fechado de dependências físicas."""

import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from postgres_manager.settings import ROOT

KINDS = (
    "database",
    "schema",
    "role",
    "membership",
    "access",
    "default_privileges",
    "foreign_key",
    "table",
    "index",
    "extension",
    "migration",
    "sql-release",
    "catalog-adoption",
    "security-operation",
    "maintenance-operation",
    "federation-operation",
)
DEDICATED = {
    "sql-release",
    "catalog-adoption",
    "security-operation",
    "maintenance-operation",
    "federation-operation",
}
SCHEMA_BASE = "https://postgresql-manager.invalid/v1/"
MAX_BYTES = 65536


class Invalid(ValueError):
    """Pedido, política ou plano inválido."""


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise Invalid("Chaves JSON duplicadas")
        value[key] = item
    return value


def load(raw, *, max_bytes=MAX_BYTES):
    if len(raw) > max_bytes:
        raise Invalid("Documento excede o limite admitido")
    try:
        return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (UnicodeError, RecursionError, json.JSONDecodeError):
        raise Invalid("Documento JSON inválido") from None


def reject_constant(_):
    raise Invalid("Constante JSON inválida")


def canonical(value):
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def reference_system_identifier_sha256(value):
    """Hash the decimal PostgreSQL identity's UTF-8 bytes, not its JSON encoding."""
    if not isinstance(value, str) or re.fullmatch(r"[0-9]{1,20}", value) is None:
        raise Invalid("Identidade física de referência exige string decimal PostgreSQL")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def adoption_fingerprint(system_identifier, sha, oid):
    return digest(
        {
            "version": 1,
            "system_identifier": system_identifier,
            "request_sha256": sha,
            "catalog_oid": oid,
        }
    )


def read(path, *, max_bytes=MAX_BYTES):
    if not path.is_file() or path.is_symlink():
        raise Invalid("Esperado ficheiro JSON regular")
    with path.open("rb") as file:
        return load(file.read(max_bytes + 1), max_bytes=max_bytes)


def validators():
    registry = Registry()
    schemas = {}
    for path in sorted((ROOT / "contracts/v1").glob("*.schema.json")):
        schema = read(path)
        Draft202012Validator.check_schema(schema)
        uri = SCHEMA_BASE + path.name
        schemas[path.name.split(".")[0]] = schema | {"$id": uri}
        registry = registry.with_resource(
            uri,
            Resource.from_contents(
                schemas[path.name.split(".")[0]], default_specification=DRAFT202012
            ),
        )
    return {
        kind: Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
        for kind, schema in schemas.items()
    }


VALIDATORS = validators()


def validate(value, kind):
    errors = VALIDATORS[kind].iter_errors(value)
    error = next(errors, None)
    if error is not None:
        location = ".".join(map(str, error.absolute_path)) or "<raiz>"
        raise Invalid(f"{kind}: {location}: regra {error.validator}")


def request(value, *, policy=None):
    if not isinstance(value, dict) or value.get("kind") not in KINDS:
        raise Invalid("Tipo de contrato desconhecido")
    kind = value["kind"]
    validate(value, kind)
    spec = value["spec"]
    project = value["project"]
    databases = (
        [spec["name"]] if kind == "database" else [spec["database"]] if "database" in spec else []
    )
    roles = [spec[k] for k in ("owner", "grantee", "creator", "group", "member") if k in spec]
    if kind == "role":
        roles.append(spec["name"])
    scope = (policy or {}).get("projects", {}).get(project, {}).get("catalog_scope")
    if scope is not None:
        if any(
            name.startswith("pg_") or name in {"public", "postgres", "template0", "template1"}
            for name in databases + roles
        ):
            raise Invalid("Nome físico reservado")
        if not set(databases) <= set(scope["databases"]) or not set(roles) <= set(scope["roles"]):
            raise Invalid("Nome físico fora do âmbito de catálogo do projeto")
    elif any(not re.fullmatch(project + r"__[a-z][a-z0-9_]*", name) for name in databases + roles):
        raise Invalid("Database e roles exigem o prefixo do projeto")
    schemas = [spec["schema"], *spec.get("additional_schemas", [])] if "schema" in spec else []
    if kind == "foreign_key":
        if len(spec["columns"]) != len(spec["referenced_columns"]):
            raise Invalid("FK local exige listas de colunas do mesmo tamanho")
        schemas = list({*schemas, spec["referenced_schema"]})
    if any(
        name.startswith("pg_") or name in {"public", "information_schema", "manager_internal"}
        for name in schemas
    ):
        raise Invalid("Schema reservado")
    if len(set(schemas)) != len(schemas):
        raise Invalid("Schema repetido no âmbito da release")
    if kind == "table" and len({c["name"] for c in spec["columns"]}) != len(spec["columns"]):
        raise Invalid("Colunas duplicadas")
    if kind == "membership" and spec["member"] == spec["group"]:
        raise Invalid("Membership reflexivo")
    if value["operation"] == "reference":
        if scope is None:
            raise Invalid("Referência exige âmbito físico protegido")
        ref = spec["reference"]
        views = ref.get("views", [])
        if len({v["name"] for v in views}) != len(views) or any(
            len({c["name"] for c in v["columns"]}) != len(v["columns"]) for v in views
        ):
            raise Invalid("Referência com vistas ou colunas repetidas")
        if any(view["options"] != sorted(view["options"]) for view in views):
            raise Invalid("Opções da vista referida exigem ordem canónica")
    if kind == "schema" and "owner" in spec and spec["purpose"] != "consumer":
        raise Invalid("Owner delegado requer schema consumer")
    if kind == "migration" and not spec["column"]["nullable"]:
        raise Invalid("A migração v1 adiciona apenas coluna nullable")
    if kind == "default_privileges":
        allowed = (
            {"SELECT", "INSERT", "UPDATE", "DELETE", "REFERENCES"}
            if spec["object_type"] == "tables"
            else {"SELECT", "USAGE", "UPDATE"}
        )
        if spec["privilege"] not in allowed or spec["creator"] == spec["grantee"]:
            raise Invalid("Default privilege incompatível")
    return value


def resource_key(item):
    s = item["spec"]
    kind = item["kind"]
    match kind:
        case "database" | "role":
            fields = (s["name"],)
        case "schema":
            fields = (s["database"], s["schema"])
        case "membership":
            fields = (s["group"], s["member"])
        case "access":
            fields = (
                s["target"],
                s["database"],
                s.get("schema"),
                s.get("name"),
                s["grantee"],
                s["privilege"],
            )
            if s["target"] == "column":
                fields += (s["column"],)
            if s["target"] == "function":
                fields += (tuple(s["argument_types"]),)
        case "default_privileges":
            fields = (
                s["database"],
                s["schema"],
                s["creator"],
                s["grantee"],
                s["object_type"],
                s["privilege"],
            )
        case "table" | "index":
            fields = (s["database"], s["schema"], s["name"])
        case "foreign_key":
            fields = (s["database"], s["schema"], s["table"], s["name"])
        case "extension":
            fields = (s["database"], s["name"])
        case "security-operation" | "maintenance-operation" | "federation-operation":
            fields = (item["project"], item["id"], s["instance"])
        case "catalog-adoption":
            fields = (s["instance"], item["project"], s["observed_sha256"])
        case "sql-release":
            fields = (s["instance"], s["database"], s["schema"], s["plan_dir"], s["tag"])
        case "migration":
            fields = (s["database"], s["schema"], s["table"], s["column"]["name"])
    return (kind, *fields)


def immediate_requirements(item):
    s = item["spec"]
    kind = item["kind"]
    required = set()
    if kind in DEDICATED:
        return required
    if "database" in s:
        required.add(("database", s["database"]))
    if kind != "schema" and "schema" in s:
        required.add(("schema", s["database"], s["schema"]))
    for field in ("owner", "grantee", "creator", "group", "member"):
        if field in s:
            required.add(("role", s[field]))
    if kind == "foreign_key":
        required.add(("schema", s["database"], s["referenced_schema"]))
    if kind in ("index", "migration"):
        required.add(("table", s["database"], s["schema"], s["table"]))
    return required


def expires(item, now):
    return bool(item.get("expires_at") and datetime.fromisoformat(item["expires_at"]) <= now)


def reference_graph(items, by_key):
    """References authorize observation and a closed read-only grant surface."""
    refs = {sha: item for sha, item in items.items() if item["operation"] == "reference"}
    databases = {i["spec"]["name"]: sha for sha, i in refs.items() if i["kind"] == "database"}
    for sha, item in refs.items():
        spec = item["spec"]
        expected = set()
        if item["kind"] == "schema":
            parent = databases.get(spec["database"])
            if parent is None or (
                items[parent]["spec"]["reference"]["system_identifier_sha256"]
                != spec["reference"]["system_identifier_sha256"]
            ):
                raise Invalid("Schema referido exige a mesma base e instância referida")
            expected.add(parent)
        if set(item["depends_on"]) != expected:
            raise Invalid("Referência não cria nem adota owners ou dependências adicionais")
    readers = {
        item["spec"]["grantee"]
        for item in items.values()
        if item["kind"] == "access" and item["spec"]["database"] in databases
    }
    for item in items.values():
        if item["operation"] == "reference":
            continue
        spec = item["spec"]
        project_references = {sha for sha, ref in refs.items() if ref["project"] == item["project"]}
        if item["kind"] == "role" and spec["login"] and project_references:
            limit = spec.get("connection_limit")
            if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
                raise Invalid("Reader referido exige connection_limit finito explícito")
            if set(item["depends_on"]) != project_references:
                raise Invalid("LOGIN referido exige todas as referências físicas antes da criação")
            continue
        if item["kind"] == "membership" and {spec["group"], spec["member"]} & readers:
            raise Invalid("Reader referido não admite memberships")
        if item["kind"] == "default_privileges" and spec["grantee"] in readers:
            raise Invalid("Reader referido não admite default privileges")
        if (
            item["kind"] == "access"
            and spec["grantee"] in readers
            and spec["database"] not in databases
        ):
            raise Invalid("Reader referido não admite acesso a outra base gerida")
        physical_db = spec.get("database", spec.get("name") if item["kind"] == "database" else None)
        if physical_db not in databases and not (set(item["depends_on"]) & refs.keys()):
            continue
        if item["kind"] != "access" or item["operation"] != "grant":
            raise Invalid("Pais referidos só permitem grants de leitura explícitos")
        role_sha = by_key.get(("role", spec["grantee"]))
        if role_sha is None or not items[role_sha]["spec"]["login"]:
            raise Invalid("Reader requer role LOGIN gerida no mesmo projeto")
        limit = items[role_sha]["spec"].get("connection_limit")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise Invalid("Reader referido exige connection_limit finito explícito")
        if spec["target"] == "database" and spec["privilege"] == "CONNECT":
            if physical_db not in databases:
                raise Invalid("CONNECT fora da base referida")
            continue
        schema_sha = by_key.get(("schema", physical_db, spec.get("schema")))
        if schema_sha not in refs:
            raise Invalid("Grant requer schema referido")
        if spec["target"] == "schema" and spec["privilege"] == "USAGE":
            continue
        if (
            spec["target"] == "view"
            and spec["privilege"] == "SELECT"
            and spec["name"]
            in {view["name"] for view in refs[schema_sha]["spec"]["reference"]["views"]}
        ):
            continue
        raise Invalid("Privilégio ou objeto fora da allowlist read-only da referência")


def plan(items, *, policy=None):
    by_key = {}
    by_id = set()
    relations = set()
    for sha, item in items.items():
        request(item, policy=policy)
        key = resource_key(item)
        identity = (item["project"], item["id"])
        if identity in by_id:
            raise Invalid("Identidade de pedido repetida no projeto")
        if sha != digest(item) or key in by_key:
            raise Invalid("Hash ou identidade em conflito")
        if item["kind"] in {"table", "index"}:
            if key[1:] in relations:
                raise Invalid("Relações com o mesmo nome no schema")
            relations.add(key[1:])
        by_key[key] = sha
        by_id.add(identity)

    reference_graph(items, by_key)
    dependencies = {}
    for sha, item in items.items():
        s = item["spec"]
        kind = item["kind"]
        deps = set(item["depends_on"])
        if any(dep not in items or items[dep]["project"] != item["project"] for dep in deps):
            raise Invalid("Dependência não aprovada, ausente ou de outro projeto")
        if item["operation"] != "grant" and any(items[d]["operation"] == "grant" for d in deps):
            raise Invalid("Recurso durável não depende de um grant revogável")
        required = immediate_requirements(item)
        if any(by_key.get(key) not in deps for key in required):
            raise Invalid("Dependência física obrigatória em falta")
        if (
            kind == "database"
            and "owner" in s
            and items[by_key["role", s["owner"]]]["spec"]["login"]
        ):
            raise Invalid("Owner da base tem de ser uma role NOLOGIN")
        if kind == "membership":
            if (
                items[by_key["role", s["group"]]]["spec"]["login"]
                or not items[by_key["role", s["member"]]]["spec"]["login"]
            ):
                raise Invalid("Apenas membros LOGIN em grupos NOLOGIN")
        if any(items[d]["kind"] in DEDICATED for d in deps):
            raise Invalid("Dependência de operação dedicada incompatível")
        if "schema" in s and kind not in DEDICATED | {"schema"}:
            parent_schema = items[by_key["schema", s["database"], s["schema"]]]
            if parent_schema["operation"] == "reference":
                dependencies[sha] = deps
                continue
            purpose = parent_schema["spec"]["purpose"]
            if kind in ("table", "index", "migration") and purpose != "managed":
                raise Invalid("DDL administrativo confinado a schemas managed")
            if kind == "extension" and purpose != "extension":
                raise Invalid("Extensão requer schema dedicado")
            if kind == "access" and s["privilege"] == "CREATE" and purpose != "consumer":
                raise Invalid("CREATE confinado a schemas consumer")
            if (
                kind == "access"
                and s["target"] in {"table", "column", "view", "function", "sequence"}
                and purpose != "consumer"
            ):
                table = ("table", s["database"], s["schema"], s["name"])
                if purpose != "managed" or s["target"] != "table" or by_key.get(table) not in deps:
                    raise Invalid("Access requer objeto gerido declarado ou schema consumer")
            if kind == "default_privileges" and purpose != "consumer":
                raise Invalid("Default privileges requer schema consumer")
        if kind == "foreign_key":
            for schema_name in {s["schema"], s["referenced_schema"]}:
                schema_key = ("schema", s["database"], schema_name)
                if items[by_key[schema_key]]["spec"]["purpose"] != "consumer":
                    raise Invalid("FK entre releases exige schemas consumer na mesma base")
        if kind in ("migration", "index"):
            table = items[by_key["table", s["database"], s["schema"], s["table"]]]["spec"]
            columns = {c["name"] for c in table["columns"]}
            if kind == "migration" and s["column"]["name"] in columns:
                raise Invalid("Coluna da migração já declarada pela tabela")
            if kind == "index" and not set(s["columns"]) <= columns:
                raise Invalid("Índice v1 requer colunas declaradas pela tabela")
        dependencies[sha] = deps

    ordered = []
    waiting = defaultdict(set)
    for sha, deps in dependencies.items():
        for dep in deps:
            waiting[dep].add(sha)
    ready = sorted(sha for sha, deps in dependencies.items() if not deps)
    while ready:
        sha = ready.pop(0)
        ordered.append(sha)
        for dependent in sorted(waiting[sha]):
            dependencies[dependent].remove(sha)
            if not dependencies[dependent]:
                ready.append(dependent)
    if len(ordered) != len(items):
        raise Invalid("Ciclo em dependências")
    return ordered
