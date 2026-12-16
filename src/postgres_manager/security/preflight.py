"""Read-only qualification of a sealed PKI request on the private runner."""

import os
from dataclasses import dataclass
from pathlib import Path

from scripts.pgmanager.contracts import Invalid, digest, read
from scripts.pgmanager.git_state import path_for
from scripts.pgmanager.github import consumer_reader, remote_request, require_ancestor, tracking_tip
from scripts.pgmanager.sealed_approvals import OID, private_commitment, verify_public_approval

from ..catalog import Catalog
from ..operations.authority import private_input
from .requests import security_binding, security_material


@dataclass(frozen=True)
class QualifiedSecurityRequest:
    proof: dict
    item: dict
    source: dict
    role: dict
    ca: Path
    directory: Path


def approved_directory(path):
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or not path.is_dir()
        or path.stat().st_uid != os.getuid()
        or path.stat().st_mode & 0o077
    ):
        raise Invalid("A verificação requer um diretório privado já preparado")
    return path


def private_source(api, policy, item, source_revision):
    if not OID.fullmatch(source_revision):
        raise Invalid("A origem privada requer um SHA Git completo")
    origin = policy["projects"][item["project"]]
    repository = origin["repository"]
    if (
        api.get(f"repos/{policy['repository']}").get("visibility") != "private"
        or "airflow_deployment" in origin
    ):
        raise Invalid("A operação PKI exige uma origem privada registada diretamente")
    reader = consumer_reader(api, policy, repository)
    if reader.get(f"repos/{repository}").get("visibility") != "private":
        raise Invalid("A operação PKI exige um pedido custodiado em repositório privado")
    require_ancestor(reader, repository, source_revision, tracking_tip(reader, origin))
    source = {"repository": repository, "commit": source_revision, "path": path_for(item)}
    if remote_request(reader, source, policy=policy) != item:
        raise Invalid("O pedido na origem privada diverge do envelope aprovado")
    return source


def qualify_sealed_security(api, policy, envelope, snapshot, source_revision):
    system_identifier = os.environ.get("PGMANAGER_SYSTEM_IDENTIFIER")
    commitment = private_commitment(
        envelope, policy, action="stage-security", system_identifier=system_identifier
    )
    proof = verify_public_approval(api, snapshot, commitment)
    item = envelope["request"]
    source = private_source(api, policy, item, source_revision)
    spec = item["spec"]
    catalog = Catalog(read(private_input("PGMANAGER_CATALOG_FILE"), max_bytes=4 * 1024 * 1024))
    instance = catalog.get("instances", spec["instance"])
    if (
        instance["environment"] != policy["environment"]
        or instance["system_identifier"] != system_identifier
        or digest(catalog.value) != spec["catalog_sha256"]
    ):
        raise Invalid("O catálogo privado ou a instância divergem do pedido aprovado")
    role = security_binding(catalog, instance, spec, source["repository"])
    ca = approved_directory(Path(os.environ["PGMANAGER_CLIENT_CA_ROOT"]) / instance["id"])
    directory = approved_directory(Path(os.environ["PGMANAGER_PKI_STATE"]))
    return QualifiedSecurityRequest(proof, item, source, role, ca, directory)


def preflight_sealed_security(api, policy, envelope, snapshot, source_revision):
    qualified = qualify_sealed_security(api, policy, envelope, snapshot, source_revision)
    security_material(qualified.directory, qualified.ca, qualified.item["spec"], qualified.role)
    return qualified.proof | {"preflight": "PASS", "operation": "READ_ONLY"}
