"""Verify durable evidence from the two protected recovery operations."""

import hashlib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from ..administration.contracts import Invalid, digest
from ..administration.receipts import verify_signed_payload
from .requests import project_capture_verified, project_copy_verified, project_restore_verified

APPROVAL_FIELDS = {"request_sha256", "manager_commit", "decision_commit", "decision_pr", "issue"}


def verify_operation(record, key, binding, action, now):
    if (
        not isinstance(record, dict)
        or set(record) != {"status", "evidence", "receipt"}
        or record["status"] != "COMPLETE"
    ):
        raise Invalid("A operação tem de fornecer o journal completo e assinado")
    payload = verify_signed_payload(record["receipt"], key)
    scope = binding["scope"]
    approval = binding[action]
    timestamp = datetime.fromisoformat(payload["verified_at"])
    if (
        not isinstance(approval, dict)
        or approval.keys() != APPROVAL_FIELDS
        or any(payload[field] != expected for field, expected in approval.items())
        or payload["project"] != binding["receipt_project"]
        or payload["instance"] != scope["instance"]
        or payload.get("scope")
        != {
            "environment": scope["environment"],
            "system_identifier_sha256": digest(scope["source"]["system_identifier"]),
        }
        or timestamp > now
        or "expires_at" in payload
        or payload["resource"]
        != {
            "kind": "maintenance-operation",
            "instance": scope["instance"],
            "environment": scope["environment"],
            "action": action,
            "evidence_sha256": digest(record["evidence"]),
        }
    ):
        raise Invalid("Recibo de recuperação diverge da aprovação, da origem ou da evidência")
    return record["evidence"], timestamp


@contextmanager
def trusted_binding(binding, public_key, operations):
    if (
        not isinstance(binding, dict)
        or binding.keys()
        != {
            "version",
            "receipt_project",
            "scope",
            "issuer_key_sha256",
        }
        | operations
        or type(binding["version"]) is not int
        or binding["version"] != 1
    ):
        raise Invalid("Binding de recuperação inválido")
    scope = binding["scope"]
    if (
        not isinstance(scope, dict)
        or not isinstance(scope.get("databases"), list)
        or not scope["databases"]
        or scope.get("environment") not in {"dev", "prd"}
    ):
        raise Invalid("O âmbito protegido tem de identificar as bases e o ambiente")
    with Path(public_key).open("rb") as stream:
        key = stream.read(8193)
    if not 0 < len(key) <= 8192 or hashlib.sha256(key).hexdigest() != binding["issuer_key_sha256"]:
        raise Invalid("Chave pública difere do emissor aprovado")
    with TemporaryDirectory(prefix="pgmanager-recovery-proof-") as directory:
        trusted = Path(directory) / "issuer.pem"
        trusted.write_bytes(key)
        yield scope, trusted


def verify_capture(backup, trusted, binding, scope, now):
    capture, verified_at = verify_operation(backup, trusted, binding, "project-backup", now)
    if not (project_capture_verified(capture, scope) and project_copy_verified(capture)):
        raise Invalid("A captura e a cópia independente não comprovam o arquivo aprovado")
    try:
        captured_at = datetime.strptime(
            capture["archive"], "pgproject-%Y%m%dT%H%M%S%fZ.gpg"
        ).replace(tzinfo=timezone.utc)
    except ValueError:
        raise Invalid("O nome assinado do arquivo não contém uma data de captura válida") from None
    # O nome é criado antes do primeiro dump. O recibo tem precisão de segundos.
    if captured_at.replace(microsecond=0) > verified_at:
        raise Invalid("A captura do arquivo é posterior à verificação assinada")
    return capture, captured_at, verified_at


def verify_project_backup(binding, backup, public_key, *, now=None):
    """Verify a signed capture and independent copy without certifying a restore."""
    now = now or datetime.now(timezone.utc)
    with trusted_binding(binding, public_key, {"project-backup"}) as (scope, trusted):
        capture, captured_at, verified_at = verify_capture(backup, trusted, binding, scope, now)
    return {
        "status": "PROJECT_BACKUP_VERIFIED",
        "project": scope["project"],
        "instance": scope["instance"],
        "environment": scope["environment"],
        "window_sha256": scope["window_sha256"],
        "archive": capture["archive"],
        "archive_sha256": capture["sha256"],
        "databases": len(scope["databases"]),
        "capture_request_sha256": binding["project-backup"]["request_sha256"],
        "captured_at": captured_at.isoformat(),
        "verified_at": verified_at.isoformat(),
    }


def verify_project_recovery(binding, backup, restore, public_key, *, now=None):
    """Prove that the independently copied archive and isolated restore are the same recovery point."""
    now = now or datetime.now(timezone.utc)
    with trusted_binding(binding, public_key, {"project-backup", "project-restore-test"}) as (
        scope,
        trusted,
    ):
        capture, _, verified_at = verify_capture(backup, trusted, binding, scope, now)
        restored, restored_at = verify_operation(
            restore, trusted, binding, "project-restore-test", now
        )
    if not (
        verified_at <= restored_at and project_restore_verified(restored, scope, capture["sha256"])
    ):
        raise Invalid(
            "A captura, a cópia independente e o restauro isolado não comprovam o mesmo ponto"
        )
    return {
        "status": "PROJECT_RECOVERY_VERIFIED",
        "project": scope["project"],
        "instance": scope["instance"],
        "environment": scope["environment"],
        "window_sha256": scope["window_sha256"],
        "archive_sha256": capture["sha256"],
        "databases": len(scope["databases"]),
        "capture_request_sha256": binding["project-backup"]["request_sha256"],
        "restore_request_sha256": binding["project-restore-test"]["request_sha256"],
    }
