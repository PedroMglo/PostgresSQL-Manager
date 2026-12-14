import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATE = Path(
    os.environ.get("POSTGRES_OPS_STATE", str(Path.home() / ".local/state/postgresql-manager"))
)
CONTAINER = os.environ.get("POSTGRES_OPS_CONTAINER", "postgresql-manager")
CONTEXT = os.environ.get("POSTGRES_OPS_DOCKER_CONTEXT", "default")
DOCKER = ["docker", "--context", CONTEXT]
