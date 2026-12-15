import json

from ..adapters.docker import docker
from ..settings import CONTAINER


def inspect():
    obj = json.loads(docker("inspect", CONTAINER))[0]
    return {
        "container": CONTAINER,
        "status": obj["State"]["Status"],
        "health": obj["State"].get("Health", {}).get("Status", "unknown"),
        "image_id": obj["Image"],
        "image": obj["Config"]["Image"],
        "memory_limit_bytes": obj["HostConfig"]["Memory"],
        "nano_cpus": obj["HostConfig"]["NanoCpus"],
        "restart_count": obj["RestartCount"],
        "oom_killed": obj["State"]["OOMKilled"],
        "ports": obj["NetworkSettings"]["Ports"],
        "networks": sorted(obj["NetworkSettings"]["Networks"]),
    }
