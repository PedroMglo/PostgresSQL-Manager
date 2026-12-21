"""Match one FDW source to its approved TLS material and authenticated peer."""

import hmac
import os
import re
import stat
from pathlib import Path

from scripts.pgmanager.postgres import Blocked

from ..operations.backup import sha256
from ..security.pki import inspect, openssl

CLIENT_OPTIONS = ("sslcert", "sslcertmode", "sslkey")


def client_options(source, material):
    if "client_tls" not in source:
        return {}
    client = material["client_tls"]
    return {
        "sslcert": client["certificate_file"],
        "sslcertmode": "require",
        "sslkey": client["key_file"],
    }


def credential_file(value, directory, *, private=False):
    if not isinstance(value, str):
        raise Blocked("Ficheiro cliente FDW fora da custódia aprovada")
    path = Path(value)
    if not path.is_absolute() or not path.is_relative_to(directory):
        raise Blocked("Ficheiro cliente FDW fora da custódia aprovada")
    try:
        if path.resolve(strict=True) != path:
            raise Blocked("Ficheiro cliente FDW fora da custódia aprovada")
        status = path.stat()
    except (OSError, ValueError):
        raise Blocked("Material cliente FDW não está disponível na custódia aprovada") from None
    if private:
        forbidden = 0o037 if status.st_uid == 0 else 0o077
    else:
        forbidden = 0o022
    if (
        not stat.S_ISREG(status.st_mode)
        or status.st_uid not in (0, os.getuid())
        or status.st_mode & forbidden
    ):
        raise Blocked("Custódia do material cliente FDW não verificada")
    return path


def verify_client_material(source, material, directory):
    approved = source["client_tls"]
    supplied = material["client_tls"]
    if (
        not isinstance(supplied, dict)
        or supplied.keys()
        != {
            "certificate_ref",
            "issuer_ref",
            "certificate_file",
            "key_file",
            "issuer_file",
            "certificate_sha256",
            "issuer_sha256",
            "serial",
            "backend_issuer_dn",
        }
        or supplied["certificate_ref"] != approved["certificate_ref"]
        or supplied["issuer_ref"] != approved["issuer_ref"]
        or not isinstance(supplied["serial"], str)
        or not re.fullmatch(r"[1-9][0-9]{0,59}", supplied["serial"])
        or not isinstance(supplied["backend_issuer_dn"], str)
        or not 1 <= len(supplied["backend_issuer_dn"].encode()) <= 63
        or any(ord(char) < 32 or ord(char) == 127 for char in supplied["backend_issuer_dn"])
    ):
        raise Blocked("Referência ao certificado cliente FDW inválida")
    certificate = credential_file(supplied["certificate_file"], directory)
    key = credential_file(supplied["key_file"], directory, private=True)
    issuer = credential_file(supplied["issuer_file"], directory)
    if sha256(issuer) != supplied["issuer_sha256"]:
        raise Blocked("Emissor cliente FDW fora da revisão aprovada")
    proof = inspect(certificate, issuer, horizon=0)
    if (
        not proof["valid_client_chain"]
        or not proof["valid_at_horizon"]
        or proof["sha256"] != supplied["certificate_sha256"]
        or str(int(proof["serial"], 16)) != supplied["serial"]
        or not hmac.compare_digest(
            openssl("x509", "-in", str(certificate), "-pubkey", "-noout").stdout,
            openssl("pkey", "-in", str(key), "-passin", "pass:", "-pubout").stdout,
        )
    ):
        raise Blocked("Certificado e chave cliente FDW não correspondem à revisão")


def verify_client_session(db, source, material):
    options = client_options(source, material)
    if not options:
        return
    actual = db.info.get_parameters()
    if any(actual.get(key) != value for key, value in options.items()):
        raise ValueError("Perfil libpq sem o certificado cliente FDW aprovado")
    row = db.execute("""
        SELECT ssl, client_serial::text AS serial, issuer_dn
        FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()
    """).fetchone()
    verify_observed_client(row, material)


def verify_observed_client(row, material):
    approved = material["client_tls"]
    if (
        not row
        or row["ssl"] is not True
        or row["serial"] != approved["serial"]
        or row["issuer_dn"] != approved["backend_issuer_dn"]
    ):
        raise ValueError("O servidor não confirmou a identidade cliente FDW aprovada")
