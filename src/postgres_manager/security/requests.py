"""Prepara material de PKI mediante decisão protegida e vínculo ao catálogo."""

import fcntl
import os
from pathlib import Path

from scripts.pgmanager.contracts import Invalid, read
from scripts.pgmanager.github import report
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.receipts import preflight_key

from ..operations.authority import instance_job, job_receipt, private_input
from ..operations.backup import sha256
from ..operations.state import atomic_json, private_dir
from .pki import inspect, issue, revoke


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


def client_ca_directory(instance):
    configured = instance.get("client_ca_directory")
    if configured is not None:
        path = Path(configured)
        if str(path) != configured:
            raise Invalid("O diretório da CA deve usar o caminho canónico no catálogo")
    else:
        path = Path(os.environ["PGMANAGER_CLIENT_CA_ROOT"]) / instance["id"]
    return approved_directory(path)


def assets(directory, spec):
    files = {}
    for key, suffix in (("csr_sha256", ".csr"), ("certificate_sha256", ".pem")):
        if key in spec:
            item = directory / (spec[key] + suffix)
            if item.is_symlink() or not item.is_file():
                raise Blocked("Material certificado aprovado indisponível")
            files[key] = item
    if "csr_sha256" in files and sha256(files["csr_sha256"]) != spec["csr_sha256"]:
        raise Blocked("CSR difere do pedido aprovado")
    return files


def security_binding(catalog, instance, spec, repository):
    if spec.get("binding_kind", "deployment") == "connect":
        binding = catalog.get("grants", spec["binding"])
        if binding["privilege"] != "CONNECT" or binding["classification"] != "manager":
            raise Blocked("A autenticação exige um grant CONNECT gerido pelo Manager")
    else:
        binding = catalog.get("bindings", spec["binding"])
    project = catalog.get("projects", binding["project"])
    role = catalog.get("roles", binding["role"])
    if (
        binding["instance"] != instance["id"]
        or project["environment"] != instance["environment"]
        or not role["login"]
        or project["repository"] != repository
    ):
        raise Blocked("Binding de certificado fora do âmbito aprovado")
    return role


def security_material(directory, ca, spec, role):
    ca_certificate = ca / "ca.crt"
    if not ca_certificate.is_file() or ca_certificate.is_symlink():
        raise Blocked("Certificado da CA já confiada indisponível")
    if inspect(ca_certificate, ca_certificate, horizon=0)["sha256"] != spec["ca_sha256"]:
        raise Blocked("Fingerprint da CA difere do pedido protegido")
    files = assets(directory, spec)
    if previous := files.get("certificate_sha256"):
        proof = inspect(previous, ca_certificate, horizon=0)
        if (
            proof["sha256"] != spec["certificate_sha256"]
            or proof["subject"] != f"CN={role['name']}"
        ):
            raise Blocked("Certificado anterior difere do certificado aprovado")
    return files


def stage_security(api, policy, revision, sha, verify_authority):
    grant, guard, catalog, instance = instance_job(
        api, policy, revision, sha, "security-operation", verify_authority
    )
    spec = grant["request"]["spec"]
    role = security_binding(catalog, instance, spec, grant["source"]["repository"])

    directory = Path(os.environ["PGMANAGER_PKI_STATE"])
    ca = client_ca_directory(instance)
    private_dir(directory)
    receipt = stage_security_material(grant, role, directory, ca, revision, guard)
    report(api, policy, grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}, receipt)
    return 0


def stage_security_material(grant, role, directory, ca, revision, guard):
    spec = grant["request"]["spec"]
    sha = grant["request_sha256"]
    key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
    preflight_key(key)
    journal = directory / f"{sha}.json"
    guard()
    fd = os.open(directory / f".{sha}.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(fd, "wb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Blocked("O pedido PKI já está em execução") from None
        files = security_material(directory, ca, spec, role)
        guard()
        if journal.exists():
            recorded = read(journal)
            if recorded["status"] != "STAGED":
                raise Blocked(
                    "Operação interrompida; reconciliar índice e material OpenSSL no anfitrião"
                )
        else:

            def record_pending():
                guard()
                atomic_json(journal, {"status": "PENDING"})

            if spec["action"] == "revoke":
                crl = revoke(
                    ca,
                    files["certificate_sha256"],
                    spec["certificate_sha256"],
                    expected_ca=spec["ca_sha256"],
                    before_write=record_pending,
                )
                evidence = {"crl_sha256": sha256(crl)}
            else:
                _, evidence = issue(
                    ca,
                    files["csr_sha256"],
                    role["name"],
                    expected_ca=spec["ca_sha256"],
                    expected_csr=spec["csr_sha256"],
                    before_write=record_pending,
                )
            recorded = {"status": "STAGED", "evidence": evidence}
            atomic_json(journal, recorded)
        guard()
        receipt = job_receipt(grant, key, revision, recorded["evidence"])
        atomic_json(journal, recorded | {"receipt": receipt})
        return receipt
