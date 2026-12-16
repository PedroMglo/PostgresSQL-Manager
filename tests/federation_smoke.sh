#!/bin/bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
image=pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782
if [[ "${1:-}" == '--pull' ]]; then
    docker --context default pull "$image"
elif [[ $# != 0 ]]; then
    printf 'Usage: %s [--pull]\n' "$0" >&2
    exit 2
fi
declare -A fingerprints

for environment in dev prd; do
    if ! result=$(docker --context default run --pull=never --rm --network none \
        --read-only --user postgres --tmpfs /scratch:rw,mode=1777,size=256m \
        --mount "type=bind,source=$root/fixtures/federation,target=/fixture,readonly" \
        --entrypoint bash "$image" /fixture/run.sh "$environment"); then
        printf '%s\n' "$result" >&2
        exit 1
    fi
    printf '%s\n' "$result"
    fingerprints[$environment]=$(sed -n 's/^system_fingerprint=//p' <<< "$result")
    [[ ${fingerprints[$environment]} =~ ^[0-9a-f]{64}$ ]]
done

[[ ${fingerprints[dev]} != "${fingerprints[prd]}" ]]
printf 'PASS separate PostgreSQL instances in isolated container networks\n'
