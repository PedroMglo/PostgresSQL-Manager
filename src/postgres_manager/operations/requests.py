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

from ..adapters.docker import query
from ..settings import ROOT, STATE
from .authority import instance_job, job_receipt, private_input
from .backup import sha256
from .state import atomic_json, private_dir


def confirm_target(instance):
    row = query("""
        SELECT system_identifier::text,
               current_setting('server_version_num')::integer / 10000 AS major
        FROM pg_control_system()
        """)[0]
    if (
        row["system_identifier"] != instance["system_identifier"]
        or row["major"] != instance["major"]
    ):
        raise Blocked("Destino Docker difere da instância aprovada")


def execute_maintenance(api, policy, revision, sha, verify_authority):
    grant, guard, _, instance = instance_job(
        api, policy, revision, sha, "maintenance-operation", verify_authority
    )
    spec = grant["request"]["spec"]
    if grant["source"]["repository"] != policy["repository"]:
        raise Blocked("Operação de instância exige pedido da autoridade administrativa")
    directory = Path(os.environ["PGMANAGER_OPERATION_STATE"])
    private_dir(directory)
    key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
    preflight_key(key)
    argv = [sys.executable, str(ROOT / "postgresctl"), spec["action"], "--json"]
    if spec["action"] == "restore-test":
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
    confirm_target(instance)
    if journal.exists():
        record = read(journal, max_bytes=4 * 1024 * 1024)
        if record["status"] != "COMPLETE":
            raise Blocked("Pedido interrompido; reconciliar o estado da operação local")
        evidence = record["evidence"]
    else:
        atomic_json(journal, {"status": "RUNNING"})
        result = subprocess.run(argv, capture_output=True, timeout=900)
        if result.returncode:
            raise Blocked("Operação nativa devolveu erro; consulte o estado privado")
        evidence = json.loads(result.stdout)
        confirm_target(instance)
        atomic_json(journal, {"status": "COMPLETE", "evidence": evidence})
    guard()
    receipt = job_receipt(grant, key, revision, evidence)
    atomic_json(journal, {"status": "COMPLETE", "evidence": evidence, "receipt": receipt})
    report(api, policy, grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}, receipt)
    return 0
