"""Precondições comuns às operações dedicadas do runner privado."""

import os
import re
from pathlib import Path

from scripts.pgmanager.contracts import Invalid
from scripts.pgmanager.postgres import Blocked


def private_input(name):
    path = Path(os.environ[name])
    if (
        not path.is_absolute()
        or path.is_symlink()
        or not path.is_file()
        or path.stat().st_uid != os.getuid()
        or path.stat().st_mode & 0o077
    ):
        raise Blocked("Ficheiro de operação privada ausente ou inseguro")
    return path


def approved_job(api, policy, snapshot_sha, sha, kind, verify_authority):
    repository = policy["repository"]
    if (
        not re.fullmatch(r"[a-f0-9]{64}", sha)
        or os.environ.get("PGMANAGER_ENABLED") != "true"
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GITHUB_SHA") != snapshot_sha
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or api.get(f"repos/{repository}").get("visibility") != "private"
    ):
        raise Blocked("Execução exige a main administrativa privada e protegida")
    approvals, withdrawals, _ = verify_authority(api, policy, snapshot_sha)
    grant = approvals.get(sha)
    if not grant or sha in withdrawals or grant["request"]["kind"] != kind:
        raise Invalid("Pedido sem aprovação válida")

    def guard():
        tip = api.get(f"repos/{repository}/branches/main")
        if not tip["protected"] or tip["commit"]["sha"] != snapshot_sha:
            raise Blocked("Revisão administrativa mudou; voltar a validar o pedido")

    return grant, guard
