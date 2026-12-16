#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
area=$(mktemp -d "${TMPDIR:-/tmp}/pgmanager-bootstrap.XXXXXXXX")
container=''
image_id=''
cleanup() {
    if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null; fi
    if [[ -n "$image_id" ]]; then
        docker run --rm --pull=never --network=none --mount "type=bind,src=$area,dst=/fixture" \
            --entrypoint /bin/chown "$image_id" -R "$(id -u):$(id -g)" /fixture
    fi
    rm -rf -- "$area"
}
trap cleanup EXIT

image='pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782'
image_id=$(docker image inspect --format '{{.Id}}' "$image")
for environment in dev prd interrupted; do
    mkdir -m 700 "$area/$environment"
    mkdir -m 755 "$area/$environment/data"
    mkdir -m 700 "$area/$environment/secrets"
    (umask 077; printf 'discardable-bootstrap-%s\n' "$environment" > "$area/$environment/secrets/postgres_password")
done
probe() {
    POSTGRES_WORKLOAD_ROOT="$area/$1" POSTGRES_OPS_STATE="$area/unconfigured-state" \
        ./postgresctl bootstrap-cluster --bootstrap-environment "$2" --bootstrap-image "$image_id"
}

dev=$(probe dev dev)
prd=$(probe prd prd)
again=$(probe dev dev)
test "$(jq -r '.status' <<< "$dev")" = INITIALIZED
test "$(jq -r '.status' <<< "$prd")" = INITIALIZED
test "$(jq -r '.status' <<< "$again")" = ALREADY_INITIALIZED
dev_id=$(jq -r '.system_identifier' <<< "$dev")
prd_id=$(jq -r '.system_identifier' <<< "$prd")
[[ "$dev_id" != "$prd_id" && "$dev_id" == "$(jq -r '.system_identifier' <<< "$again")" ]]
if probe dev prd > "$area/rejected.json" 2>&1; then
    echo 'Wrong environment was accepted' >&2
    exit 1
fi
mkdir "$area/interrupted/data/.bootstrap.interrupted"
if probe interrupted dev > "$area/rejected.json" 2>&1; then
    echo 'Nonempty target was accepted' >&2
    exit 1
fi
test -d "$area/interrupted/data/.bootstrap.interrupted"

guard=$(POSTGRES_WORKLOAD_ROOT="$area/dev" docker compose \
    -f config/environments/fedora-local/compose.yml config --format json | jq -r '.services.postgres.command[0]')
guard=${guard//'$$'/'$'}
run_guarded() {
    local env=$1
    shift
    docker run --rm --pull=never --network=none --memory=1g "$@" \
        --mount "type=bind,src=$area/dev/data,dst=/var/lib/postgresql" \
        --env PGDATA=/var/lib/postgresql/18/docker --env "PGMANAGER_EXPECTED_ENVIRONMENT=$env" \
        --entrypoint /bin/sh "$image_id" -ec "$guard"
}
if run_guarded prd > "$area/rejected.json" 2>&1; then
    echo 'Runtime entrypoint accepted a different environment' >&2
    exit 1
else
    result=$?
    if [[ "$result" != 78 ]]; then
        cat "$area/rejected.json" >&2
        exit "$result"
    fi
fi
container=$(run_guarded dev --detach)
for ((i = 0; i < 30; i++)); do
    if docker exec --user postgres "$container" pg_isready -q; then break; fi
    sleep 1
done
query() {
    docker exec --user postgres "$container" psql -AXt -v ON_ERROR_STOP=1 -c "$1"
}
test "$(query 'SELECT system_identifier FROM pg_control_system()')" = "$dev_id"
test -z "$(query 'SHOW listen_addresses')"
test "$(query "SELECT bool_and(auth_method IN ('peer','reject')) FROM pg_hba_file_rules")" = t
printf '%s\n' 'MESH-BOOTSTRAP-01 PASS separate PG18 identities, replay, rejects existing data and wrong environment, socket-only start'
