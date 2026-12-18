#!/bin/bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
image=pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782
if [[ ${1:-} == '--offsite' ]]; then
    [[ $# == 1 ]] || exit 2
    exec unshare --user --map-root-user --mount --propagation private \
        bash "$root/fixtures/mesh_recovery/offsite.sh"
fi
if [[ ${1:-} == '--restore-security' ]]; then
    [[ $# == 1 ]] || exit 2
    exec python3 "$root/fixtures/mesh_recovery/restore_security.py" "$image"
fi
fixture=run.sh
if [[ "${1:-}" == '--pitr' ]]; then
    fixture=pitr.sh
    shift
fi
if [[ "${1:-}" == '--pull' ]]; then
    shift
    [[ $# == 0 ]] || exit 2
    docker --context default pull "$image"
fi
[[ $# == 0 ]] || exit 2

run_fixture() {
    local scratch_size=$1
    shift
    docker --context default run --pull=never --rm --network none --read-only \
        --user postgres --tmpfs "/scratch:rw,mode=1777,size=$scratch_size" \
        --mount "type=bind,source=$root/fixtures/mesh_recovery,target=/fixture,readonly" \
        --entrypoint bash "$image" "/fixture/$fixture" "$@"
}

if [[ $fixture == pitr.sh ]]; then
    run_fixture 512m
    exit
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
    run_fixture 384m "${target[@]}"
done
