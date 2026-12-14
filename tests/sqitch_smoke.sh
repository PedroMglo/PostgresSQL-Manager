#!/bin/bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
tools_image=${PGMANAGER_SQITCH_SMOKE_IMAGE:-pgmanager-sqitch-test}
if [ -z "${PGMANAGER_SQITCH_SMOKE_IMAGE:-}" ]; then
    docker build -t "$tools_image" "$root/tests/fixtures/sqitch-tools"
fi
probe=$(mktemp -d)
container=pgmanager-sqitch-probe-${probe##*.}
net=$container
trap 'docker rm -f "$container" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$probe"' EXIT
docker network create --internal "$net" >/dev/null
docker run -d --name "$container" --network "$net" --network-alias target --tmpfs /var/lib/postgresql:rw,size=1g -e POSTGRES_HOST_AUTH_METHOD=trust pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782 >/dev/null
for i in {1..30}; do
    if docker exec "$container" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
    sleep 1
done
docker exec -i "$container" psql -U postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE deploy LOGIN;
REVOKE ALL ON DATABASE postgres FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO deploy;
GRANT CREATE ON DATABASE postgres TO deploy;
CREATE SCHEMA fixture AUTHORIZATION deploy;
CREATE SCHEMA fixture_registry AUTHORIZATION deploy;
CREATE SCHEMA other;
SQL
docker exec "$container" psql -U deploy -d postgres -Atc "SELECT has_schema_privilege('other','CREATE'), has_database_privilege('postgres','CREATE')"
fixture="$root/tests/fixtures/sqitch"
printf '[core]\nengine = pg\ntop_dir = /fixture\nplan_file = /fixture/sqitch.plan\n[engine "pg"]\nregistry = fixture_registry\n' > "$probe/sqitch.conf"
chmod 755 "$probe"
sqitch() {
    docker run --rm --network "$net" -v "$fixture:/fixture:ro" -v "$probe/sqitch.conf:/tmp/sqitch.conf:ro" -w /tmp -e SQITCH_CONFIG=/tmp/sqitch.conf "$tools_image" sqitch "$@"
}
sqitch --version
mkdir -p "$probe/bootstrap/deploy" "$probe/bootstrap/revert" "$probe/bootstrap/verify"
printf '%%syntax-version=1.0.0\n%%project=pgmanager_bootstrap\n\nbootstrap 2026-01-01T10:00:00Z Fixture <fixture@example.invalid>\n' > "$probe/bootstrap/sqitch.plan"
for stage in deploy revert verify; do printf 'SELECT 1;\n' > "$probe/bootstrap/$stage/bootstrap.sql"; done
docker run --rm --network "$net" -v "$probe/bootstrap:/fixture:ro" -v "$probe/sqitch.conf:/tmp/sqitch.conf:ro" -w /tmp -e SQITCH_CONFIG=/tmp/sqitch.conf "$tools_image" sqitch deploy --target db:pg://deploy@target/postgres --verify
docker exec "$container" psql -U postgres -v ON_ERROR_STOP=1 -c "REVOKE CREATE ON DATABASE postgres FROM deploy"
cat > "$probe/pg_service.conf" <<'CONFIG'
[release]
host=target
port=5432
user=deploy
sslmode=disable
CONFIG
docker run --rm --network "$net" -v "$fixture:/fixture:ro" \
    -v "$root/src:/manager:ro" \
    -v "$probe/pg_service.conf:/pg_service.conf:ro" -i \
    -e PYTHONPATH=/manager "$tools_image" python3 - <<'PYTHON'
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from postgres_manager.adapters.sqitch import run, snapshot

with TemporaryDirectory() as source, TemporaryDirectory() as target:
    source, target = Path(source), Path(target)
    shutil.copytree("/fixture", source / "database")
    git = ["git", "-C", str(source), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["add", "."], check=True)
    subprocess.run(git + ["commit", "-qm", "Synthetic release"], check=True)
    revision = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    snapshot(source, revision, "database", target)
    args = (Path("/pg_service.conf"), "release", "postgres", "fixture_registry")
    for stage in ("deploy", "verify", "deploy"):
        run(target, stage, *args, "@v1")
    try:
        run(target, "deploy", *args, "@broken")
    except RuntimeError:
        pass
    else:
        raise AssertionError("Broken migration unexpectedly passed")
    run(target, "verify", *args, "@v1")
    with (target / "verify" / "objects.sql").open("a") as script:
        script.write("\\echo fixture\n")
    try:
        run(target, "verify", *args, "@v1")
    except RuntimeError:
        pass
    else:
        raise AssertionError("psql restricted mode was not applied")
    print("Sqitch adapter: deploy/verify/repeat/failure/verify PASS")
PYTHON
test "$(docker exec "$container" psql -U postgres -Atc "SELECT to_regclass('fixture.partial') IS NULL")" = t
