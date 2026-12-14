"""Prepara material de PKI mediante decisão protegida e vínculo ao catálogo."""

import os
from pathlib import Path

from scripts.pgmanager.contracts import read
from scripts.pgmanager.github import report
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.receipts import preflight_key

from ..operations.authority import instance_job, job_receipt, private_input
from ..operations.backup import sha256
from ..operations.state import atomic_json, private_dir
from .pki import inspect, issue, revoke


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


def stage_security(api, policy, revision, sha, verify_authority):
    grant, guard, catalog, instance = instance_job(
        api, policy, revision, sha, "security-operation", verify_authority
    )
    spec = grant["request"]["spec"]
    binding = catalog.get("bindings", spec["binding"])
    project = catalog.get("projects", binding["project"])
    role = catalog.get("roles", binding["role"])
    if (
        binding["instance"] != instance["id"]
        or not role["login"]
        or project["repository"] != grant["source"]["repository"]
    ):
        raise Blocked("Binding de certificado fora do âmbito aprovado")

    directory = Path(os.environ["PGMANAGER_PKI_STATE"])
    ca = Path(os.environ["PGMANAGER_CLIENT_CA_ROOT"]) / instance["id"]
    private_dir(directory)
    private_dir(ca)
    key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
    preflight_key(key)
    if inspect(ca / "ca.crt", ca / "ca.crt")["sha256"] != spec["ca_sha256"]:
        raise Blocked("Fingerprint da CA difere do pedido protegido")
    files = assets(directory, spec)
    previous = files.get("certificate_sha256")
    if previous:
        proof = inspect(previous, ca / "ca.crt", horizon=0)
        if (
            proof["sha256"] != spec["certificate_sha256"]
            or proof["subject"] != f"CN={role['name']}"
        ):
            raise Blocked("Certificado anterior difere do certificado aprovado")
    journal = directory / f"{sha}.json"
    guard()
    if journal.exists():
        recorded = read(journal)
        if recorded["status"] != "STAGED":
            raise Blocked(
                "Operação interrompida; reconciliar índice e material OpenSSL no anfitrião"
            )
    else:
        atomic_json(journal, {"status": "PENDING"})
        if spec["action"] == "revoke":
            crl = revoke(ca, previous, spec["certificate_sha256"])
            evidence = {"crl_sha256": sha256(crl)}
        else:
            _, evidence = issue(ca, files["csr_sha256"], role["name"])
        recorded = {"status": "STAGED", "evidence": evidence}
        atomic_json(journal, recorded)
    guard()
    receipt = job_receipt(grant, key, revision, recorded["evidence"])
    atomic_json(journal, recorded | {"receipt": receipt})
    report(api, policy, grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}, receipt)
    return 0
