#!/bin/bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
image=pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782
if [[ "${1:-}" == '--pull' ]]; then
    docker --context default pull "$image"
elif [[ $# != 0 ]]; then
    exit 2
fi
python3 - "$root/../templates/mesh.catalog.example.json" <<'PY' | while IFS= read -r line; do
import json
import sys

with open(sys.argv[1]) as source:
    catalog = json.load(source)
for instance in catalog["instances"]:
    names = [entry["name"] for entry in catalog["databases"] if entry["instance"] == instance["id"]]
    print(instance["environment"], *names)
PY
    read -r -a target <<< "$line"
    docker --context default run --pull=never --rm --network none --read-only \
        --user postgres --tmpfs /scratch:rw,mode=1777,size=384m \
        --mount "type=bind,source=$root/fixtures/mesh_recovery,target=/fixture,readonly" \
        --entrypoint bash "$image" /fixture/run.sh "${target[@]}"
done
