"""Check the two synthetic host profiles without creating containers or volumes."""

import json
import os
import subprocess
from pathlib import Path

CONFIG = Path(__file__).resolve().parents[1] / "config/environments/fedora-local"
VARIABLES = {
    "COMPOSE_PROJECT_NAME",
    "POSTGRES_OPS_CONTAINER",
    "POSTGRES_WORKLOAD_ROOT",
    "POSTGRES_HOST_PORT",
    "POSTGRES_CONSUMERS_NETWORK",
    "PGMANAGER_EXPECTED_ENVIRONMENT",
}


def render(profile=None):
    command = ["docker", "compose", "-f", str(CONFIG / "compose.yml")]
    environment = {name: value for name, value in os.environ.items() if name not in VARIABLES}
    if profile is not None:
        command += ["--env-file", str(CONFIG / f"mesh-{profile}.env.example")]
    else:
        environment["POSTGRES_WORKLOAD_ROOT"] = "/srv/example/legacy-postgres"
    output = subprocess.check_output(
        [*command, "config", "--format", "json"], env=environment, timeout=30
    )
    return json.loads(output)


def role_of(configuration, expected_environment=""):
    service = configuration["services"]["postgres"]
    (port,) = service["ports"]
    (mount,) = service["volumes"]
    assert port["host_ip"] == "127.0.0.1" and port["target"] == 5432
    assert "pg_control" in service["command"][0]
    assert mount["target"] == "/var/lib/postgresql"
    assert mount["bind"]["create_host_path"] is False
    assert service["environment"]["PGMANAGER_EXPECTED_ENVIRONMENT"] == expected_environment
    owners = (
        configuration["name"],
        service["container_name"],
        port["published"],
        mount["source"],
        configuration["secrets"]["postgres_password"]["file"],
        configuration["networks"]["default"]["name"],
        configuration["networks"]["consumers"]["name"],
    )
    return owners


if __name__ == "__main__":
    legacy = role_of(render())
    assert legacy[:3] == ("postgres", "postgresql-manager", "5432"), legacy
    dev = role_of(render("dev"), "dev")
    prd = role_of(render("prd"), "prd")
    assert all(left != right for left, right in zip(dev, prd, strict=True)), (dev, prd)
    print("PASS MESH-ENV-01 legacy defaults and independent DEV/PRD Compose bindings")
