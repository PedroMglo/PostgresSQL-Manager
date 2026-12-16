#!/usr/bin/env python3
"""CI efémera: nenhum dado/credencial da workstation."""

import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
name = "pgops-ci-" + uuid.uuid4().hex[:10]
image = "pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782"


def docker(*args, **kwargs):
    return subprocess.run(["docker", "--context", "default", *args], check=True, **kwargs)


if os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted":
    subprocess.run(
        ["bash", ROOT / "tests/prepare_hosted_pg_image.sh", image], check=True, timeout=180
    )


with tempfile.TemporaryDirectory() as temp:
    env = dict(os.environ, POSTGRES_OPS_STATE=temp, POSTGRES_OPS_CONTAINER=name)
    docker(
        "run",
        "-d",
        "--name",
        name,
        "--network",
        "none",
        "--tmpfs",
        "/var/lib/postgresql:rw,size=1g",
        "-e",
        "POSTGRES_HOST_AUTH_METHOD=trust",
        image,
    )
    try:
        for _ in range(60):
            p = subprocess.run(
                ["docker", "exec", name, "pg_isready", "-U", "postgres"], capture_output=True
            )
            if p.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Synthetic server unavailable")
        subprocess.run(["bash", ROOT / "tests/bootstrap_cluster_smoke.sh"], check=True, timeout=180)
        docker(
            "exec",
            name,
            "psql",
            "-U",
            "postgres",
            "-c",
            "CREATE ROLE demo; CREATE TABLE public.demo(id bigint PRIMARY KEY, value text); INSERT INTO public.demo VALUES(1,'synthetic'),(2,'synthetic'); GRANT SELECT ON public.demo TO demo; CREATE EXTENSION vector;",
        )
        ctl = [sys.executable, str(ROOT / "scripts/postgresctl.py")]
        for cmd in ("health", "inventory", "init-backup"):
            subprocess.run(ctl + [cmd], env=env, check=True, stdout=subprocess.DEVNULL)
        # O servidor isolado só tem esta sessão cliente, embora tenha vários processos internos.
        observed = subprocess.run(ctl + ["metrics"], env=env, check=True, capture_output=True)
        metrics = json.loads(observed.stdout)[0]
        if metrics["connections"] != 1 or metrics["background_processes"] < 1:
            raise RuntimeError("Background processes incorrectly counted as client connections")
        # O runner não tem SSD independente; backup local deve existir apesar da falha da cópia.
        p = subprocess.run(ctl + ["backup"], env=env, capture_output=True)
        if p.returncode != 1 or not list((Path(temp) / "backups").glob("pgops-*.gpg")):
            raise RuntimeError("Backup degraded path invalid")
        subprocess.run(ctl + ["restore-test"], env=env, check=True)
    finally:
        docker("rm", "-f", name)

subprocess.run([sys.executable, ROOT / "tests/compose_profiles.py"], check=True, timeout=60)
subprocess.run(["bash", ROOT / "tests/mesh_recovery_smoke.sh"], check=True, timeout=240)
