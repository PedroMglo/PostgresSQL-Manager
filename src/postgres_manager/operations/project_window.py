"""Vincula o verificador local da janela de manutenção ao pedido protegido."""

import hashlib
import json
import os
import secrets
import subprocess
import sys

from scripts.pgmanager.postgres import Blocked

from .backup import file_snapshot

CONTRACT = "postgres-ops.project-window-check.v1"
MAX_BYTES = 64 * 1024


def project_window_verifier(path, expected_sha256, scope):
    observed = file_snapshot(path)
    if not 0 < observed["bytes"] <= MAX_BYTES:
        raise Blocked("Verificador privado da janela fora do tamanho admitido")
    code = path.read_bytes()
    if file_snapshot(path) != observed or hashlib.sha256(code).hexdigest() != expected_sha256:
        raise Blocked("Verificador da janela difere do SHA-256 protegido")
    identity = {key: scope[key] for key in ("project", "instance", "environment", "window_sha256")}

    def check():
        challenge = secrets.token_hex(16)
        request = {"contract": CONTRACT, **identity, "challenge": challenge}
        try:
            result = subprocess.run(
                [sys.executable, "-IB", "-c", code.decode("utf-8")],
                input=json.dumps(request).encode(),
                capture_output=True,
                timeout=60,
                env={"PATH": os.defpath, "LANG": "C.UTF-8"},
                check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            raise Blocked("Não foi possível verificar a janela ativa de captura") from error
        if result.returncode or len(result.stdout) > MAX_BYTES:
            raise Blocked("O verificador não confirmou a janela ativa de captura")
        try:
            response = json.loads(result.stdout)
        except ValueError as error:
            raise Blocked("Resposta inválida do verificador da janela") from error
        if response != request | {"status": "HELD"}:
            raise Blocked("A janela ativa, o projeto ou o desafio de verificação mudou")
        return scope["window_sha256"]

    return check
