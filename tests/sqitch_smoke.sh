#!/bin/bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
tools_image=${PGMANAGER_SQITCH_SMOKE_IMAGE:-pgmanager-sqitch-test}
if [ -z "${PGMANAGER_SQITCH_SMOKE_IMAGE:-}" ]; then
    tools_context="$root/tests/fixtures/sqitch-tools"
    if [[ ${RUNNER_ENVIRONMENT:-} == github-hosted ]]; then
        read -r instruction base _ < "$tools_context/Dockerfile"
        [[ "$instruction" == FROM && "$base" =~ @sha256:[a-f0-9]{64}$ ]]
        bash "$root/tests/prepare_hosted_pg_image.sh" "$base" \
            docker --context default build -t "$tools_image" "$tools_context"
    else
        docker build -t "$tools_image" "$tools_context"
    fi
fi
fixture=$(mktemp -d /tmp/pgmanager-sqitch.XXXXXXXX)
prefix=pgmanager-sqitch-${fixture##*.}
database=example__app
containers=()
cleanup() {
    if [ "${#containers[@]}" -ne 0 ]; then
        docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$fixture"
}
trap cleanup EXIT

mkdir "$fixture/bin"
cat > "$fixture/bin/sqitch" <<WRAPPER
#!/bin/sh
exec docker run --rm --network none -v '$fixture:$fixture' -w "\$PWD" \\
    -e HOME -e LANG -e SQITCH_CONFIG -e PGSERVICEFILE -e PGSERVICE \\
    -e PGCONNECT_TIMEOUT -e PGOPTIONS '$tools_image' sqitch "\$@"
WRAPPER
chmod 700 "$fixture/bin/sqitch"
export PATH="$fixture/bin:$PATH"
export TMPDIR="$fixture"
export PGSERVICEFILE="$fixture/pg_service.conf"
touch "$PGSERVICEFILE"
chmod 600 "$PGSERVICEFILE"

bootstrap="$fixture/bootstrap"
mkdir -p "$bootstrap"/{deploy,revert,verify}
printf '%%syntax-version=1.0.0\n%%project=pgmanager_bootstrap\n\nbootstrap 2026-01-01T10:00:00Z Fixture <fixture@example.invalid>\n' > "$bootstrap/sqitch.plan"
for stage in deploy revert verify; do printf 'SELECT 1;\n' > "$bootstrap/$stage/bootstrap.sql"; done
printf '[core]\nengine = pg\ntop_dir = .\nplan_file = sqitch.plan\n[engine "pg"]\nregistry = fixture_registry\n' > "$bootstrap/sqitch.conf"

for environment in dev prd; do
    container="$prefix-$environment"
    socket="$fixture/$environment"
    mkdir -m 777 "$socket"
    docker run -d --name "$container" --network none --tmpfs /var/lib/postgresql:rw,size=1g \
        --mount "type=bind,source=$socket,target=$socket" -e POSTGRES_HOST_AUTH_METHOD=trust \
        pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782 \
        -c "unix_socket_directories=/var/run/postgresql,$socket" >/dev/null
    containers+=("$container")
    for _attempt in {1..30}; do
        if docker exec "$container" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
        sleep 1
    done
    docker exec -i "$container" psql -h "$socket" -U postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE example__deploy LOGIN;
CREATE ROLE example__audit LOGIN;
CREATE ROLE example__owner;
CREATE DATABASE example__app OWNER example__owner;
\connect example__app
REVOKE ALL ON DATABASE example__app FROM PUBLIC;
GRANT CONNECT, CREATE ON DATABASE example__app TO example__deploy;
GRANT CONNECT, CREATE ON DATABASE example__app TO example__audit;
CREATE SCHEMA fixture AUTHORIZATION example__deploy;
CREATE SCHEMA fixture_registry AUTHORIZATION example__deploy;
CREATE SCHEMA audit AUTHORIZATION example__audit;
CREATE SCHEMA audit_registry AUTHORIZATION example__audit;
CREATE SCHEMA other;
CREATE TABLE other.items(id bigint);
GRANT EXECUTE ON FUNCTION pg_control_system() TO example__deploy;
SQL
    printf '[%s-release]\nhost=%s\nport=5432\nuser=example__deploy\ndbname=%s\n' \
        "$environment" "$socket" "$database" >> "$PGSERVICEFILE"
    printf '[%s-audit]\nhost=%s\nport=5432\nuser=example__audit\ndbname=%s\n' \
        "$environment" "$socket" "$database" >> "$PGSERVICEFILE"
    (
        cd "$bootstrap"
        PGSERVICE="$environment-release" SQITCH_CONFIG="$bootstrap/sqitch.conf" \
            sqitch deploy --target "db:pg:///$database" --verify
        sed 's/fixture_registry/audit_registry/' sqitch.conf > audit.conf
        PGSERVICE="$environment-audit" SQITCH_CONFIG="$bootstrap/audit.conf" \
            sqitch deploy --target "db:pg:///$database" --verify
    )
    docker exec "$container" psql -h "$socket" -U postgres -d "$database" -v ON_ERROR_STOP=1 \
        -c "REVOKE CREATE ON DATABASE example__app FROM example__deploy, example__audit"
done

PYTHONPATH="$root:$root/src" python "$root/tests/release_smoke.py" "$fixture"
PYTHONPATH="$root:$root/src" python "$root/tests/domain_audit_smoke.py" "$fixture" "$database"
