"""Operação OpenSSL de CA cliente, com custódia e publicação explícitas."""

import contextlib
import fcntl
import os
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from ..operations.backup import sha256
from ..operations.state import private_dir
from ..settings import ROOT

CLIENT_CA = ROOT / "security/client-ca.cnf"


def openssl(*args, cwd=None, check=True):
    try:
        result = subprocess.run(
            ["openssl", *args],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("Operação OpenSSL excedeu o prazo") from None
    if check and result.returncode:
        raise RuntimeError(f"OpenSSL {args[0]} falhou (exit {result.returncode})")
    return result


def inspect(certificate, ca, horizon=30):
    certificate = str(certificate.resolve(strict=True))
    ca = str(ca.resolve(strict=True))
    fields = openssl(
        "x509",
        "-in",
        certificate,
        "-noout",
        "-nameopt",
        "RFC2253",
        "-subject",
        "-issuer",
        "-serial",
        "-startdate",
        "-enddate",
        "-sha256",
        "-fingerprint",
    ).stdout.decode()
    data = dict(line.split("=", 1) for line in fields.splitlines())
    return {
        "subject": data["subject"],
        "issuer": data["issuer"],
        "serial": data["serial"],
        "not_before": data["notBefore"],
        "not_after": data["notAfter"],
        "sha256": data["sha256 Fingerprint"].replace(":", "").lower(),
        "valid_client_chain": openssl(
            "verify",
            "-purpose",
            "sslclient",
            "-CAfile",
            ca,
            certificate,
            check=False,
        ).returncode
        == 0,
        "valid_at_horizon": openssl(
            "x509",
            "-in",
            certificate,
            "-noout",
            "-checkend",
            str(horizon * 86400),
            check=False,
        ).returncode
        == 0,
    }


@contextlib.contextmanager
def authority_lock(directory):
    directory = directory.resolve(strict=True)
    private_dir(directory)
    for name in ("ca.crt", "ca.key", "index.txt", "serial", "crlnumber"):
        entry = directory / name
        if entry.is_symlink() or not entry.is_file() or entry.stat().st_uid != os.getuid():
            raise ValueError("Estado da CA incompleto ou inseguro")
    if (directory / "ca.key").stat().st_mode & 0o077:
        raise ValueError("A chave CA exige permissões privadas")
    private_dir(directory / "issued")
    fd = os.open(directory / "ca.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(fd, "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield directory


def issue(directory, csr, role, *, days=30, expected_ca=None, expected_csr=None, before_write=None):
    """Emite um novo serial sem instalar o certificado nem revogar o anterior."""
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", role) or not 1 <= days <= 90:
        raise ValueError("Role ou validade não permitida")
    with authority_lock(directory) as ca, TemporaryDirectory(dir=ca) as work:
        ca_certificate = ca / "ca.crt"
        if (
            expected_ca
            and inspect(ca_certificate, ca_certificate, horizon=0)["sha256"] != expected_ca
        ):
            raise ValueError("A CA mudou antes da emissão")
        reviewed = Path(work) / "request.csr"
        shutil.copyfile(csr.resolve(strict=True), reviewed)
        if expected_csr and sha256(reviewed) != expected_csr:
            raise ValueError("O CSR mudou antes da emissão")
        candidate = Path(work) / "candidate.pem"
        if before_write is not None:
            before_write()
        openssl(
            "ca",
            "-batch",
            "-config",
            str(CLIENT_CA),
            "-in",
            str(reviewed),
            "-out",
            str(candidate),
            "-subj",
            f"/CN={role}",
            "-days",
            str(days),
            "-rand_serial",
            "-notext",
            cwd=ca,
        )
        proof = inspect(candidate, ca / "ca.crt", horizon=0)
        if proof["subject"] != f"CN={role}" or not proof["valid_client_chain"]:
            raise ValueError("Certificado emitido fora do perfil cliente")
        final = ca / "issued" / f"{proof['serial']}.pem"
        # OpenSSL guarda uma cópia com esse serial no seu diretório new_certs_dir.
        if inspect(final, ca / "ca.crt")["sha256"] != proof["sha256"]:
            raise RuntimeError("Cópia do certificado não corresponde à emissão")
        return final, proof


def revoke(directory, certificate, expected_sha256, *, expected_ca=None, before_write=None):
    """Regista revogação por fingerprint e gera uma CRL recuperável após falha."""
    with authority_lock(directory) as ca, TemporaryDirectory(dir=ca) as work:
        ca_certificate = ca / "ca.crt"
        if (
            expected_ca
            and inspect(ca_certificate, ca_certificate, horizon=0)["sha256"] != expected_ca
        ):
            raise ValueError("A CA mudou antes da revogação")
        reviewed = Path(work) / "certificate.pem"
        shutil.copyfile(certificate.resolve(strict=True), reviewed)
        certificate = reviewed
        proof = inspect(certificate, ca / "ca.crt")
        if proof["sha256"] != expected_sha256:
            raise ValueError("Fingerprint diferente da revogação aprovada")
        openssl(
            "verify",
            "-no_check_time",
            "-purpose",
            "sslclient",
            "-CAfile",
            str(ca / "ca.crt"),
            str(certificate),
        )
        status = openssl(
            "ca",
            "-config",
            str(CLIENT_CA),
            "-status",
            proof["serial"],
            cwd=ca,
            check=False,
        )
        if before_write is not None:
            before_write()
        if b"=Revoked" not in status.stderr + status.stdout:
            openssl("ca", "-batch", "-config", str(CLIENT_CA), "-revoke", str(certificate), cwd=ca)
        candidate = Path(work) / "candidate.crl"
        openssl("ca", "-gencrl", "-config", str(CLIENT_CA), "-out", str(candidate), cwd=ca)
        openssl("crl", "-in", str(candidate), "-noout", "-verify", "-CAfile", str(ca / "ca.crt"))
        final = ca / "clients.crl"
        candidate.replace(final)
        return final
