"""Compile desired infrastructure to the existing protected request format."""

from scripts.pgmanager.contracts import digest, plan, reference_system_identifier_sha256

from . import KINDS


def provisioning_requests(catalog, project_id, instance_id):
    items, _ = compile_project(catalog, project_id, instance_id)
    return items


def catalog_scope(catalog, project_id, instance_id):
    scope = {"project": project_id}
    for collection in ("databases", "roles"):
        scope[collection] = sorted(
            item["name"]
            for item in catalog.items[collection].values()
            if item["project"] == project_id
            and item["instance"] == instance_id
            and item["classification"]
            in ({"manager", "reference"} if collection == "databases" else {"manager"})
        )
    return scope


def authorize_provisioning(catalog, policy, approvals, system_identifier):
    scopes = {key: entry for key, entry in policy["projects"].items() if "catalog_scope" in entry}
    environment = policy.get("environment")
    if environment is None:
        if catalog.new_only or scopes:
            raise ValueError("Catálogo new-only exige ambiente explícito na autoridade")
        return None

    instance = catalog.get("instances", policy["instance"])
    if instance["environment"] != environment or instance["system_identifier"] != system_identifier:
        raise ValueError("Política, catálogo e identidade física não coincidem")

    if scopes and not catalog.new_only:
        raise ValueError("Os nomes físicos vinculados exigem catálogo new-only")

    projects = {
        project["request_project"]: project
        for project in catalog.items["projects"].values()
        if project["environment"] == environment and "request_project" in project
    }
    requested_projects = {approval["request"]["project"] for approval in approvals.values()}
    for key, entry in scopes.items():
        if key not in projects and key not in requested_projects:
            continue
        project = projects.get(key)
        if (
            not project
            or project["repository"] != entry["repository"]
            or catalog_scope(catalog, project["id"], instance["id"])
            != {
                **entry["catalog_scope"],
                "databases": sorted(entry["catalog_scope"]["databases"]),
                "roles": sorted(entry["catalog_scope"]["roles"]),
            }
        ):
            raise ValueError(
                "Política de nomes físicos diverge do projeto ou da instância do catálogo"
            )
    expected = {}
    for sha, grant in approvals.items():
        request_project = grant["request"]["project"]
        project = projects.get(request_project)
        if project is None or request_project not in scopes:
            if catalog.new_only:
                raise ValueError("Decisão física sem âmbito protegido no catálogo new-only")
            continue
        if request_project not in expected:
            expected[request_project] = provisioning_requests(
                catalog, project["id"], instance["id"]
            )
        if (
            grant["source"]["repository"] != project["repository"]
            or sha not in expected[request_project]
            or "adoption_sha256" in grant
        ):
            raise ValueError("Decisão física diverge do catálogo de provisionamento")

    executors = {
        catalog.get("roles", schema["owner"])["name"]
        for schema in catalog.items["schemas"].values()
        if schema["instance"] == instance["id"]
        and schema["classification"] == "manager"
        and schema.get("purpose") in {"managed", "extension"}
    }
    if len(executors) > 1:
        raise ValueError("Catálogo declara mais de uma identidade administrativa na instância")
    return next(iter(executors), None)


def compile_project(catalog, project_id, instance_id):
    project = catalog.get("projects", project_id)
    instance = catalog.get("instances", instance_id)
    if "request_project" not in project or project["environment"] != instance["environment"]:
        raise ValueError("Projeto sem contrato de provisionamento para a instância")
    items = {}
    identities = {}
    entries = [
        (kind, entry)
        for kind, collection in KINDS.items()
        for entry in catalog.items[collection].values()
        if entry["project"] == project_id
        and entry["instance"] == instance_id
        and entry["classification"] != "external"
    ]
    references = [
        (kind, entry) for kind, entry in entries if entry["classification"] == "reference"
    ]
    reference_keys = {(kind, entry["id"]) for kind, entry in references}
    # Parents must be observed before any new LOGIN can inherit even PUBLIC rights.
    ordered_entries = references + [
        (kind, entry) for kind, entry in entries if entry["classification"] != "reference"
    ]
    for kind, entry in ordered_entries:
        request_kind = "access" if kind == "grant" else kind
        if entry["classification"] == "reference":
            spec, dependencies = build_reference_spec(catalog, kind, entry, instance)
        else:
            spec, dependencies = build_spec(catalog, kind, entry)
        if kind == "role" and spec["login"]:
            dependencies |= reference_keys
        if not dependencies <= identities.keys():
            raise ValueError("Provisionamento depende de recurso externo ou ausente")
        request = {
            "version": 1,
            "kind": request_kind,
            "id": entry["id"].replace("-", "_"),
            "project": project["request_project"],
            "operation": "reference"
            if entry["classification"] == "reference"
            else "grant"
            if kind in {"grant", "membership", "default_privileges"}
            else "create",
            "depends_on": sorted(identities[key] for key in dependencies),
            "spec": spec,
        }
        if entry["classification"] == "reference":
            request["expires_at"] = entry["expires_at"]
        sha = digest(request)
        identities[kind, entry["id"]] = sha
        items[sha] = request
    scope = catalog_scope(catalog, project_id, instance_id)
    policy = {"projects": {project["request_project"]: {"catalog_scope": scope}}}
    return {sha: items[sha] for sha in plan(items, policy=policy)}, identities


def build_spec(catalog, kind, entry):
    deps = set()

    def resolve(target, field):
        identity = entry[field]
        deps.add((target, identity))
        return catalog.get(KINDS[target], identity)["name"]

    spec = {}
    if "database" in entry:
        spec["database"] = resolve("database", "database")
    if "schema" in entry:
        spec["schema"] = resolve("schema", "schema")
    if "name" in entry:
        spec["name"] = entry["name"]
    if "privilege" in entry:
        spec["privilege"] = entry["privilege"]
    match kind:
        case "role":
            spec["login"] = entry["login"]
            if "connection_limit" in entry:
                spec["connection_limit"] = entry["connection_limit"]
        case "database":
            if "connection_limit" not in entry:
                raise ValueError(
                    "A base gerida exige connection_limit no catálogo de provisionamento"
                )
            spec.update(owner=resolve("role", "owner"), connection_limit=entry["connection_limit"])
        case "schema":
            spec["schema"] = spec.pop("name")
            spec["purpose"] = entry["purpose"]
            if spec["purpose"] == "consumer":
                spec["owner"] = resolve("role", "owner")
            elif (
                entry["object_manager"] != "manager"
                or catalog.get("roles", entry["owner"])["classification"] != "external"
            ):
                raise ValueError("Schema administrativo exige o owner executor externo")
        case "extension":
            spec["version"] = entry["version"]
        case "foreign_key":
            spec.update(
                {
                    field: entry[field]
                    for field in ("table", "columns", "referenced_table", "referenced_columns")
                }
            )
            spec["referenced_schema"] = resolve("schema", "referenced_schema")
        case "membership":
            spec.update(group=resolve("role", "role"), member=resolve("role", "member"))
        case "grant":
            spec["grantee"] = resolve("role", "role")
            if "column" in entry:
                spec.update(target="column", name=entry["table"], column=entry["column"])
            elif "function" in entry:
                spec.update(
                    target="function",
                    name=entry["function"],
                    argument_types=entry["argument_types"],
                )
            elif "table" in entry:
                spec.update(target="table", name=entry["table"])
            elif "view" in entry:
                spec.update(target="view", name=entry["view"])
            else:
                spec["target"] = "schema" if "schema" in entry else "database"
        case "default_privileges":
            spec.update(
                creator=resolve("role", "creator"),
                grantee=resolve("role", "role"),
                object_type=entry["object_type"],
            )
    return spec, deps


def build_reference_spec(catalog, kind, entry, instance):
    if kind not in {"database", "schema"}:
        raise ValueError("Apenas bases e schemas podem ser referências")
    reference = entry["reference"]
    owner = catalog.get("roles", entry["owner"])
    if (
        reference["system_identifier_sha256"]
        != reference_system_identifier_sha256(instance["system_identifier"])
        or owner["classification"] != "external"
        or reference["owner"] != owner["name"]
    ):
        raise ValueError("Referência diverge da instância ou owner externo observado")
    if kind == "database":
        return {"name": entry["name"], "reference": reference}, set()
    database = catalog.get("databases", entry["database"])
    if database["classification"] != "reference":
        raise ValueError("Schema referido exige base referida")
    return {"database": database["name"], "schema": entry["name"], "reference": reference}, {
        ("database", entry["database"])
    }
