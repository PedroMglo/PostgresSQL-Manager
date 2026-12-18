"""Executa operações nativas já usadas pelo postgresctl após aprovação."""

import json
import os
import subprocess
import sys
from pathlib import Path

from scripts.pgmanager.contracts import read
from scripts.pgmanager.github import report
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.receipts import preflight_key

from ..settings import ROOT, STATE
from .authority import instance_job, job_receipt, private_input
from .backup import sha256, source_identity
from .state import atomic_json, private_dir


def restore_evidence_matches_archive(evidence, archive_sha256):
    return (
        isinstance(evidence, dict)
        and evidence.get("status") == "PASS"
        and evidence.get("archive_sha256") == archive_sha256
    )


def restore_security_verified(evidence, archive_sha256):
    if not restore_evidence_matches_archive(evidence, archive_sha256):
        return False
    databases = evidence.get("databases")
    return (
        evidence.get("global_security_comparison") == "PASS"
        and isinstance(databases, list)
        and bool(databases)
        and all(
            isinstance(database, dict)
            and database.get("data_comparison") == "PASS"
            and database.get("schema_security_comparison") == "PASS"
            for database in databases
        )
    )


def confirm_target(expected_source):
    if source_identity() != expected_source:
        raise Blocked("Destino Docker difere da instância aprovada")


def execute_maintenance(api, policy, revision, sha, verify_authority):
    grant, guard, _, instance = instance_job(
        api, policy, revision, sha, "maintenance-operation", verify_authority
    )
    spec = grant["request"]["spec"]
    action = spec["action"]
    if grant["source"]["repository"] != policy["repository"]:
        raise Blocked("Operação de instância exige pedido da autoridade administrativa")
    directory = Path(os.environ["PGMANAGER_OPERATION_STATE"])
    private_dir(directory)
    key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
    preflight_key(key)
    expected_source = {field: instance[field] for field in ("system_identifier", "major")}
    require_archive_source = action in {"backup", "restore-test"}
    argv = [sys.executable, str(ROOT / "postgresctl"), action, "--json"]
    if require_archive_source:
        argv += ["--expected-source", expected_source["system_identifier"], str(instance["major"])]
    if action == "restore-test":
        candidates = [
            p
            for p in (STATE / "backups").glob("pgops-*.gpg")
            if p.is_file() and not p.is_symlink() and sha256(p) == spec["archive_sha256"]
        ]
        if len(candidates) != 1:
            raise Blocked("Arquivo aprovado não está disponível na instância")
        argv += ["--archive", str(candidates[0])]
    guard()
    journal = directory / f"{sha}.json"
    confirm_target(expected_source)
    evidence = None
    if journal.exists():
        record = read(journal, max_bytes=4 * 1024 * 1024)
        if record["status"] != "COMPLETE":
            raise Blocked("Pedido interrompido; reconciliar o estado da operação local")
        evidence = record["evidence"]
        if (
            action == "restore-test"
            and restore_evidence_matches_archive(evidence, spec["archive_sha256"])
            and ("global_security_comparison" not in evidence or "source" not in evidence)
        ):
            # Refresh a legacy proof of the same approved archive in a disposable target.
            evidence = None
    ran_operation = evidence is None
    if ran_operation:
        atomic_json(journal, {"status": "RUNNING"})
        result = subprocess.run(argv, capture_output=True, timeout=900)
        if result.returncode:
            raise Blocked("Operação nativa devolveu erro; consulte o estado privado")
        evidence = json.loads(result.stdout)
        confirm_target(expected_source)
    if require_archive_source and (
        not isinstance(evidence, dict) or evidence.get("source") != expected_source
    ):
        raise Blocked("A evidência não comprova a origem PostgreSQL do ambiente aprovado")
    if action == "restore-test" and not restore_security_verified(evidence, spec["archive_sha256"]):
        raise Blocked("Restauro sem prova de dados, roles e ACL para o arquivo aprovado")
    if ran_operation:
        atomic_json(journal, {"status": "COMPLETE", "evidence": evidence})
    guard()
    receipt = job_receipt(
        grant | {"system_identifier": expected_source["system_identifier"]},
        key,
        revision,
        evidence,
    )
    atomic_json(journal, {"status": "COMPLETE", "evidence": evidence, "receipt": receipt})
    report(api, policy, grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}, receipt)
    return 0
