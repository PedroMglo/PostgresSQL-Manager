"""Initialize an empty, explicitly bound PG18 data root with network access disabled."""

import os
import re
from pathlib import Path

from ..adapters.docker import docker
from ..settings import ROOT


def bootstrap_cluster(workload, image, environment):
    if environment not in {"dev", "prd"} or not re.fullmatch(r"sha256:[a-f0-9]{64}", image or ""):
        raise ValueError("Bootstrap exige ambiente e image ID local imutável sha256")
    if not workload:
        raise ValueError("POSTGRES_WORKLOAD_ROOT deve identificar o workload aprovado")
    workload = Path(workload)
    data = workload / "data"
    password = workload / "secrets/postgres_password"
    script = ROOT / "config/environments/fedora-local/bootstrap-pgdata.sh"
    if not all(
        path.is_absolute() and path.resolve(strict=True) == path for path in (data, password)
    ):
        raise ValueError("Bootstrap exige paths absolutos existentes, sem symlinks")
    if (
        not data.is_dir()
        or data.stat().st_uid != os.getuid()
        or data.stat().st_mode & 0o022
        or not password.is_file()
        or password.stat().st_uid != os.getuid()
        or password.stat().st_mode & 0o077
        or password.stat().st_size == 0
        or any("," in str(path) for path in (data, password, script))
    ):
        raise ValueError("Volume ou credencial de arranque sem permissões seguras")
    identity = data.stat()
    result = docker(
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--memory=1g",
        "--pids-limit=256",
        "--security-opt=no-new-privileges:true",
        "--read-only",
        "--tmpfs",
        "/run/bootstrap-tmp:rw,nosuid,nodev,noexec,size=1m",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=16m",
        "--mount",
        f"type=bind,src={data},dst=/bootstrap",
        "--mount",
        f"type=bind,src={password},dst=/run/bootstrap-input/postgres_password,readonly",
        "--mount",
        f"type=bind,src={script},dst=/run/bootstrap-input/init.sh,readonly",
        "--entrypoint",
        "/bin/sh",
        image,
        "/run/bootstrap-input/init.sh",
        environment,
        f"{identity.st_dev}:{identity.st_ino}",
        timeout=120,
    ).decode("ascii")
    match = re.fullmatch(r"(INITIALIZED|ALREADY_INITIALIZED) ([0-9]{1,20})\n", result)
    if not match:
        raise RuntimeError("Bootstrap não devolveu a identidade esperada do cluster")
    status, system_identifier = match.groups()
    return {"status": status, "environment": environment, "system_identifier": system_identifier}
