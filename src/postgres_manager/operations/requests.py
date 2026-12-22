"""Executa operações nativas já usadas pelo postgresctl após aprovação."""

import json
import os
import subprocess
import sys
from pathlib import Path

from scripts.pgmanager.contracts import digest, read
from scripts.pgmanager.github import report
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.receipts import preflight_key

from ..settings import ROOT, STATE
from .authority import instance_job, job_receipt, private_input
from .backup import sha256, source_identity
from .project_backup import (
    ARCHIVE,
    CHECKSUM,
    capture_project_archive,
    copy_project_archive,
    project_scope,
)
from .project_restore import load_role_baseline, restore_project_archive
from .project_window import project_window_verifier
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


def reviewed_project_scope(catalog, item, expected_source):
    spec = item["spec"]
    scope = read(private_input("PGMANAGER_PROJECT_BACKUP_SCOPE_FILE"), max_bytes=1024 * 1024)
    if not isinstance(scope, dict) or digest(scope) != spec["scope_sha256"]:
        raise Blocked("Âmbito de restauro difere do digest protegido")
    project = catalog.get("projects", scope["project"])
    if project.get("request_project") != item["project"] or scope["source"] != expected_source:
        raise Blocked("Âmbito pertence a outro projeto ou instância")
    expected = project_scope(
        catalog,
        project=scope["project"],
        instance=spec["instance"],
        database_ids=[row["id"] for row in scope["databases"]],
        live=[
            {key: row[key] for key in ("name", "oid", "owner")}
            | {"allow_connections": True, "is_template": False}
            for row in scope["databases"]
        ],
        source=expected_source,
        window_sha256=scope["window_sha256"],
        role_baseline_sha256=scope["role_baseline_sha256"],
        restore_image=scope["restore_image"],
    )
    if expected != scope:
        raise Blocked("Âmbito do arquivo diverge do catálogo protegido")
    return expected


def project_capture_verified(evidence, scope):
    return (
        isinstance(evidence, dict)
        and evidence.get("status") == "PASS"
        and all(
            evidence.get(field) == scope[field]
            for field in ("project", "source", "window_sha256", "role_baseline_sha256")
        )
        and evidence.get("scope_sha256") == digest(scope)
        and type(evidence.get("databases")) is int
        and evidence["databases"] == len(scope["databases"])
        and isinstance(evidence.get("archive"), str)
        and ARCHIVE.fullmatch(evidence["archive"]) is not None
        and isinstance(evidence.get("sha256"), str)
        and CHECKSUM.fullmatch(evidence["sha256"]) is not None
    )


def project_copy_verified(evidence):
    copy = evidence.get("independent_copy")
    return (
        isinstance(copy, dict)
        and copy.get("status") == "PASS"
        and copy.get("archive") == evidence["archive"]
        and copy.get("sha256") == evidence["sha256"]
        and isinstance(copy.get("local_file"), dict)
        and isinstance(copy.get("offsite_file"), dict)
        and type(copy["local_file"].get("device")) is int
        and type(copy["offsite_file"].get("device")) is int
        and copy["local_file"]["device"] != copy["offsite_file"]["device"]
    )


def project_restore_verified(evidence, scope, archive_sha256):
    if not restore_evidence_matches_archive(evidence, archive_sha256):
        return False
    fields = ("project", "source", "restore_image", "window_sha256", "role_baseline_sha256")
    if (
        any(evidence.get(field) != scope[field] for field in fields)
        or evidence.get("scope_sha256") != digest(scope)
        or evidence.get("independent_copy_verified") is not True
        or evidence.get("role_security_comparison") != "PASS"
    ):
        return False
    databases = evidence.get("databases")
    return (
        isinstance(databases, list)
        and len(databases) == len(scope["databases"])
        and all(
            isinstance(row, dict)
            and row.get("data_comparison") == "PASS"
            and row.get("schema_security_comparison") == "PASS"
            for row in databases
        )
        and {row.get("name") for row in databases} == {row["name"] for row in scope["databases"]}
    )


def execute_maintenance(api, policy, revision, sha, verify_authority):
    grant, guard, catalog, instance = instance_job(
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
    scoped_restore = action == "project-restore-test"
    scoped_backup = action == "project-backup"
    require_archive_source = action in {
        "backup",
        "restore-test",
        "project-backup",
        "project-restore-test",
    }
    scope = None
    if scoped_restore or scoped_backup:
        scope = reviewed_project_scope(catalog, grant["request"], expected_source)
        role_baseline = private_input("PGMANAGER_PROJECT_ROLE_BASELINE_FILE")
        load_role_baseline(role_baseline, scope)
    if scoped_backup:
        check_window = project_window_verifier(
            private_input("PGMANAGER_PROJECT_WINDOW_VERIFIER_FILE"),
            spec["window_verifier_sha256"],
            scope,
        )
    argv = [sys.executable, str(ROOT / "postgresctl"), action, "--json"]
    if action in {"backup", "restore-test"}:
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
    pending_copy = False
    if journal.exists():
        record = read(journal, max_bytes=4 * 1024 * 1024)
        pending_copy = scoped_backup and record["status"] == "CAPTURED"
        if record["status"] != "COMPLETE" and not pending_copy:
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
        if scoped_backup:
            check_window()
        atomic_json(journal, {"status": "RUNNING"})
        if scoped_backup:

            def window_guard():
                guard()
                return check_window()

            evidence = capture_project_archive(scope, check_window=window_guard)
            if not project_capture_verified(evidence, scope):
                raise Blocked("A captura não comprova o âmbito de projeto aprovado")
            atomic_json(journal, {"status": "CAPTURED", "evidence": evidence})
            pending_copy = True
        elif scoped_restore:
            evidence = restore_project_archive(
                spec["archive_name"],
                expected_sha256=spec["archive_sha256"],
                scope=scope,
                role_baseline=role_baseline,
            )
        else:
            result = subprocess.run(argv, capture_output=True, timeout=900)
            if result.returncode:
                raise Blocked("Operação nativa devolveu erro; consulte o estado privado")
            evidence = json.loads(result.stdout)
        confirm_target(expected_source)
    if scoped_backup:
        if not project_capture_verified(evidence, scope):
            raise Blocked("A captura não comprova o âmbito de projeto aprovado")
        if not pending_copy and not project_copy_verified(evidence):
            raise Blocked("O journal não comprova a cópia independente do projeto")
        guard()
        copy = copy_project_archive(
            STATE / "project-backups" / evidence["archive"],
            expected_sha256=evidence["sha256"],
            verify_only=not pending_copy,
        )
        evidence = evidence | {"independent_copy": copy}
        ran_operation = ran_operation or pending_copy
        if not project_copy_verified(evidence):
            raise Blocked("A captura do projeto exige uma cópia independente verificada")
    if require_archive_source and (
        not isinstance(evidence, dict) or evidence.get("source") != expected_source
    ):
        raise Blocked("A evidência não comprova a origem PostgreSQL do ambiente aprovado")
    if action == "restore-test" and not restore_security_verified(evidence, spec["archive_sha256"]):
        raise Blocked("Restauro sem prova de dados, roles e ACL para o arquivo aprovado")
    if scoped_restore and not project_restore_verified(evidence, scope, spec["archive_sha256"]):
        raise Blocked("Restauro do projeto sem prova da cópia independente, dados, roles e ACL")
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
