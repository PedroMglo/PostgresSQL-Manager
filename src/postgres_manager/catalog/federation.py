"""Compile virtual federation boundaries from the private Manager catalogue."""

from datetime import datetime, timezone

from scripts.pgmanager.contracts import digest, expires

from .federation_energy import (
    ENERGY_OUTPUT_COLUMNS,
    ENERGY_SCHEMA,
    ENERGY_SCOPE_COLUMNS,
    ENERGY_VERSION,
    ENERGY_VIEWS,
)


def validate_federation(catalog):
    federation_databases = [
        item for item in catalog.items["databases"].values() if item.get("purpose") == "federation"
    ]
    if len({item["instance"] for item in federation_databases}) != len(federation_databases):
        raise ValueError("Cada instância admite uma única base de federação")
    sources = catalog.items["federation_sources"]
    interfaces = catalog.items["federation_interfaces"]
    inherited_roles = {entry["member"] for entry in catalog.items["memberships"].values()}
    default_grantees = {entry["role"] for entry in catalog.items["default_privileges"].values()}
    object_owners = {
        item["owner"]
        for collection in ("databases", "schemas")
        for item in catalog.items[collection].values()
    }
    servers = set()
    remote_mappings = set()
    credentials = set()
    endpoint_environments = {}
    client_certificates = set()
    client_issuer_environments = {}
    relations = set()
    publication_relations = set()
    origin_relations = set()
    published_schemas = {}
    for interface in interfaces.values():
        source = catalog.get("federation_sources", interface["source"])
        published_schemas.setdefault(source["origin_reader"], set()).add(interface["origin_schema"])

    for source in sources.values():
        local = catalog.get("databases", source["database"])
        remote = catalog.get("databases", source["origin_database"])
        owner = catalog.related("roles", source["mapping_role"], local)
        reader = catalog.related("roles", source["origin_reader"], remote)
        if (
            local.get("purpose") != "federation"
            or local["classification"] != "manager"
            or remote.get("purpose", "domain") != "domain"
            or remote["instance"] != local["instance"]
        ):
            raise ValueError("A federação só admite uma origem de domínio da própria instância")
        if (
            owner["login"]
            or owner["classification"] != "manager"
            or owner["id"] in inherited_roles
            or not reader["login"]
            or reader["classification"] != "manager"
            or reader["id"] in (object_owners | inherited_roles | default_grantees)
        ):
            raise ValueError(
                "A federação exige owner NOLOGIN e leitor dedicado sem privilégios herdados"
            )
        reader_grants = [
            grant for grant in catalog.items["grants"].values() if grant["role"] == reader["id"]
        ]
        if not any(
            grant["database"] == remote["id"] and grant["privilege"] == "CONNECT"
            for grant in reader_grants
        ) or any(
            grant["database"] != remote["id"]
            or grant["privilege"] not in {"CONNECT", "USAGE"}
            or (
                grant["privilege"] == "USAGE"
                and grant["schema"] not in published_schemas.get(reader["id"], set())
            )
            for grant in reader_grants
        ):
            raise ValueError(
                "O leitor federado exige CONNECT na origem e USAGE só em schemas publicados"
            )

        if energy := source.get("energy_feed"):
            validate_energy_source(catalog, source, remote, energy, interfaces.values())

        server = (local["id"], source["server"])
        remote_mapping = (local["id"], remote["id"], reader["id"])
        credential = source["credential_ref"]
        environment = catalog.get("instances", local["instance"])["environment"]
        if server in servers or remote_mapping in remote_mappings or credential in credentials:
            raise ValueError("Server, mapping ou credencial de federação repetidos")
        if endpoint_environments.setdefault(source["endpoint_ref"], environment) != environment:
            raise ValueError("A referência de endpoint não pode ser partilhada entre DEV e PRD")
        if client := source.get("client_tls"):
            certificate = client["certificate_ref"]
            if certificate in client_certificates:
                raise ValueError("Certificado cliente FDW associado a mais de uma origem")
            if (
                client_issuer_environments.setdefault(client["issuer_ref"], environment)
                != environment
            ):
                raise ValueError("O emissor de certificados cliente não pode cruzar DEV e PRD")
            client_certificates.add(certificate)
        servers.add(server)
        remote_mappings.add(remote_mapping)
        credentials.add(credential)

    for interface in interfaces.values():
        source = catalog.get("federation_sources", interface["source"])
        producer = catalog.get("schemas", interface["origin_schema"])
        target = catalog.get("schemas", interface["schema"])
        if (
            producer["database"] != source["origin_database"]
            or not (producer["name"].startswith("dp_") or "energy_feed" in source)
            or target["database"] != source["database"]
            or target["classification"] != "manager"
            or target["object_manager"] != "manager"
            or target["owner"] != source["mapping_role"]
        ):
            raise ValueError(
                "A interface exige schema publicado na origem e schema gerido na federação"
            )
        relation = (target["id"], interface["relation"])
        origin_relation = (source["id"], producer["id"], interface["origin_relation"])
        if relation in relations or origin_relation in origin_relations:
            raise ValueError("Relação federada repetida")
        source_columns = interface["columns"] + interface.get("origin_only_columns", [])
        if len({column["name"] for column in source_columns}) != len(source_columns):
            raise ValueError("Colunas duplicadas na interface de federação")
        relations.add(relation)
        origin_relations.add(origin_relation)
        if publication := interface.get("publication"):
            schema = catalog.related("schemas", publication["schema"], target)
            if (
                schema["database"] != target["database"]
                or schema["id"] == target["id"]
                or schema["owner"] != source["mapping_role"]
                or schema["classification"] != "manager"
                or schema["object_manager"] != "manager"
            ):
                raise ValueError("A vista exige um schema distinto e gerido na base federada")
            view = (schema["id"], publication["relation"])
            if view in publication_relations:
                raise ValueError("Vista federada repetida")
            publication_relations.add(view)
            for reader in publication["readers"]:
                role = catalog.related("roles", reader, target)
                grants = {
                    (item["database"], item.get("schema"), item["privilege"])
                    for item in catalog.items["grants"].values()
                    if item["role"] == reader
                }
                if (
                    not role["login"]
                    or role["classification"] != "manager"
                    or reader in (inherited_roles | object_owners | default_grantees)
                    or (schema["database"], schema["id"], "USAGE") not in grants
                    or (schema["database"], None, "CONNECT") not in grants
                    or any(
                        database == target["database"]
                        and (granted_schema == target["id"] or privilege == "CREATE")
                        for database, granted_schema, privilege in grants
                    )
                ):
                    raise ValueError(
                        "O leitor da vista exige acesso exclusivo à publicação federada"
                    )
    if relations & publication_relations:
        raise ValueError("Uma vista federada colide com uma foreign table")


def validate_energy_source(catalog, source, remote, energy, interfaces):
    owner = catalog.related("roles", energy["release_owner"], remote)
    selected = [item for item in interfaces if item["source"] == source["id"]]
    if (
        "client_tls" not in source
        or not owner["login"]
        or owner["id"] == source["origin_reader"]
        or len(selected) != len(ENERGY_VIEWS)
        or {item["origin_relation"] for item in selected} != ENERGY_VIEWS
    ):
        raise ValueError("A origem Energy exige mTLS, owner de release e quatro vistas declaradas")
    for item in selected:
        producer = catalog.related("schemas", item["origin_schema"], remote)
        source_columns = {
            column["name"]: column["type"]
            for column in item["columns"] + item.get("origin_only_columns", [])
        }
        local_columns = {column["name"]: column["type"] for column in item["columns"]}
        if local_columns != ENERGY_OUTPUT_COLUMNS[item["origin_relation"]]:
            raise ValueError("A vista Energy diverge das colunas da interface de recibos")
        if any(source_columns.get(name) != kind for name, kind in ENERGY_SCOPE_COLUMNS.items()):
            raise ValueError("As vistas Energy exigem stream UUID e ambiente text na origem")
        if (
            producer["name"] != ENERGY_SCHEMA
            or producer["owner"] != owner["id"]
            or item["interface_version"] != ENERGY_VERSION
            or len(item.get("publication", {}).get("readers", [])) != 1
        ):
            raise ValueError("A origem Energy exige o contrato publicado e um leitor por interface")
    if len({item["publication"]["readers"][0] for item in selected}) != 1:
        raise ValueError("As vistas Energy exigem o mesmo leitor local dedicado")


def federation_plan(catalog, instance_id, *, now=None):
    now = now or datetime.now(timezone.utc)
    instance = catalog.get("instances", instance_id)
    sources = {}
    for item in sorted(catalog.items["federation_sources"].values(), key=lambda entry: entry["id"]):
        database = catalog.get("databases", item["database"])
        if database["instance"] != instance_id:
            continue
        sources[item["id"]] = item | {
            "database_name": database["name"],
            "origin_database_name": catalog.get("databases", item["origin_database"])["name"],
            "mapping_role_name": catalog.get("roles", item["mapping_role"])["name"],
            "origin_reader_name": catalog.get("roles", item["origin_reader"])["name"],
            "options": {"sslmode": "verify-full", "updatable": False, "truncatable": False},
        }
        if energy := item.get("energy_feed"):
            sources[item["id"]]["energy_feed"] = energy | {
                "release_owner_name": catalog.get("roles", energy["release_owner"])["name"],
            }
    interfaces = [
        item
        | {
            "schema_name": catalog.get("schemas", item["schema"])["name"],
            "origin_schema_name": catalog.get("schemas", item["origin_schema"])["name"],
            "status": "EXPIRED" if expires(item, now) else "CANDIDATE",
        }
        for item in sorted(
            catalog.items["federation_interfaces"].values(), key=lambda entry: entry["id"]
        )
        if item["source"] in sources
    ]
    for item in interfaces:
        if energy := sources[item["source"]].get("energy_feed"):
            item["energy_scope"] = {
                "stream": energy["stream"],
                "environment": instance["environment"],
            }
        if publication := item.get("publication"):
            item["publication"] = publication | {
                "schema_name": catalog.get("schemas", publication["schema"])["name"],
                "reader_names": sorted(
                    catalog.get("roles", role)["name"] for role in publication["readers"]
                ),
            }
    desired = {
        "instance": instance_id,
        "environment": instance["environment"],
        "system_identifier_sha256": digest(instance["system_identifier"]),
        "sources": list(sources.values()),
        "interfaces": interfaces,
    }
    scope = desired | {
        "interfaces": [
            {key: value for key, value in item.items() if key != "status"} for item in interfaces
        ]
    }
    return desired | {
        "status": "PLAN_ONLY",
        "catalog_sha256": digest(catalog.value),
        "scope_sha256": digest(scope),
    }
