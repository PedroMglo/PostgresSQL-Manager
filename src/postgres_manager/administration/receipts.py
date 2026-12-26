"""Recibos Ed25519 verificáveis pela autoridade de origem."""

import base64
import binascii
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from .contracts import Invalid, canonical, digest, validate

MAX_AGE = timedelta(hours=2)


def crypto(mode, key, payload, signature=None):
    with TemporaryDirectory(prefix="pgmanager-receipt-") as area:
        root = Path(area)
        data = root / "payload"
        data.write_bytes(payload)
        args = ["openssl", "pkeyutl", mode, "-rawin", "-inkey", str(key), "-in", str(data)]
        if signature is not None:
            sign = root / "signature"
            sign.write_bytes(signature)
            args += ["-pubin", "-sigfile", str(sign)]
        result = subprocess.run(args, timeout=10, capture_output=True)
        if result.returncode:
            raise Invalid("Falhou a operação de assinatura do recibo")
        return result.stdout


def preflight_key(key):
    der = subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
        capture_output=True,
        timeout=10,
    )
    if (
        der.returncode
        or len(der.stdout) != 44
        or not der.stdout.startswith(bytes.fromhex("302a300506032b6570032100"))
    ):
        raise Invalid("A chave de assinatura deve ser Ed25519")


def sign(key, payload):
    validate(payload, "receipt")
    preflight_key(key)
    envelope = {
        "payload": payload,
        "signature": base64.b64encode(crypto("-sign", key, canonical(payload))).decode(),
    }
    validate(envelope, "signed_receipt")
    return envelope


def verify_signed_payload(envelope, key):
    validate(envelope, "signed_receipt")
    payload = envelope["payload"]
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
    except binascii.Error:
        raise Invalid("Assinatura malformada") from None
    crypto("-verify", key, canonical(payload), signature)
    return payload


def verify(envelope, key, binding, expected_revision, *, environment=None, now=None):
    return _verify_connect(
        envelope, key, binding, expected_revision, environment=environment, now=now, max_age=MAX_AGE
    )


def verify_connect_receipt(envelope, key, binding, expected_revision, *, environment, now=None):
    """Verify a scoped CONNECT receipt obtained from the authority's current report."""
    if environment not in ("dev", "prd"):
        raise Invalid("O recibo CONNECT exige um ambiente dev ou prd")
    return _verify_connect(
        envelope, key, binding, expected_revision, environment=environment, now=now, max_age=None
    )


def _verify_connect(envelope, key, binding, expected_revision, *, environment, now, max_age):
    now = now or datetime.now(timezone.utc)
    validate(binding, "binding")
    payload = verify_signed_payload(envelope, key)
    age = now - datetime.fromisoformat(payload["verified_at"])
    proof = payload["resource"]
    expected = binding["resource"]
    scope = binding.get("scope")
    if environment is not None and (scope is None or scope["environment"] != environment):
        raise Invalid("Binding fora do ambiente esperado")
    if (
        payload["status"] != "VERIFIED"
        or payload["pre"] != "PASS"
        or payload["post"] != "PASS"
        or payload["manager_commit"] != expected_revision
        or age < timedelta(0)
        or (max_age is not None and age > max_age)
        or (payload.get("expires_at") and datetime.fromisoformat(payload["expires_at"]) <= now)
        or payload["project"] != binding["project"]
        or payload["instance"] != binding["instance"]
        or payload.get("scope") != scope
        or payload["request_sha256"] != binding["request_sha256"]
        or digest(envelope) != binding["receipt_sha256"]
        or proof
        != {
            "kind": "access",
            "target": "database",
            "privilege": "CONNECT",
            "database": expected["database"],
            "grantee": expected["role"],
        }
    ):
        raise Invalid("Prova fora do âmbito, expirada ou revisão obsoleta")
    return payload


def payload(sha, grant, state, policy, revision, run, now, *, system_identifier=None):
    item = grant["request"]
    spec = item["spec"]
    identity = {
        key: spec[key]
        for key in ("database", "schema", "name", "target", "grantee", "privilege")
        if key in spec
    }
    if item["operation"] == "reference":
        if "adoption_commit" in grant:
            raise Invalid("Uma observação de referência não é uma adoção")
        identity.update(operation="reference", reference_sha256=digest(spec["reference"]))
    value = {
        "version": 1,
        "project": item["project"],
        "instance": policy["instance"],
        "request_sha256": sha,
        "manager_commit": revision,
        "decision_commit": grant["merge_commit"],
        "decision_pr": grant["pr"],
        "issue": grant["issue"],
        "status": "VERIFIED",
        "pre": state["pre"],
        "post": state["post"],
        "verified_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "resource": {"kind": item["kind"], **identity},
        "run": run,
    }
    if "environment" in policy:
        if not system_identifier:
            raise Invalid("Instância física em falta para a emissão do recibo")
        value["scope"] = {
            "environment": policy["environment"],
            "system_identifier_sha256": digest(system_identifier),
        }
    if "adoption_commit" in grant:
        value["adoption_commit"] = grant["adoption_commit"]
    deadline = state.get("expires_at", item.get("expires_at"))
    if deadline is not None:
        try:
            expiry = datetime.fromisoformat(deadline)
        except (TypeError, ValueError):
            raise Invalid("Prazo do recibo inválido") from None
        if expiry.tzinfo is None:
            raise Invalid("Prazo do recibo exige timezone explícito")
        if expiry <= now:
            raise Invalid("A autorização expirou antes da emissão do recibo")
        value["expires_at"] = expiry.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return value
