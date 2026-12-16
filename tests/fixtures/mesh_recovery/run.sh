#!/bin/bash
set -euo pipefail
umask 077

environment=$1
shift
[[ $# == 8 ]]
[[ $environment == dev || $environment == prd ]]
databases=("$@")
backup_dir=/scratch/backup
mkdir "$backup_dir"

export PGUSER=postgres PGHOST=/scratch PGPORT=5432
source_cluster=/scratch/source
shadow_cluster=/scratch/shadow
trap 'pg_ctl -D "$source_cluster" -m fast stop >/dev/null 2>&1 || true
      pg_ctl -D "$shadow_cluster" -m fast stop >/dev/null 2>&1 || true' EXIT

start() {
    local cluster=$1
    initdb -D "$cluster" --auth=trust --no-locale >/dev/null
    pg_ctl -D "$cluster" -l "$cluster/server.log" -o "-h '' -k $PGHOST" -w start >/dev/null
    psql -X -qAt -v ON_ERROR_STOP=1 -d postgres -c 'SELECT system_identifier FROM pg_control_system()'
}

sql() {
    psql -X -qAt -v ON_ERROR_STOP=1 "$@"
}

digest() {
    sql -d "$1" -c 'SELECT id, revision, payload FROM raw.history ORDER BY id' |
        sha256sum | cut -d' ' -f1
}

source_id=$(start "$source_cluster")
# Test cutover from a frozen and internally consistent fixture. Native dumps
# are separate snapshots, so stop writers before collecting this manifest.
for database in "${databases[@]}"; do
    createdb -- "$database"
    sql -d postgres -v db="$database" <<'SQL'
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
SQL
    if [[ $database == fixture_federation ]]; then
        continue
    fi
    sql -d "$database" -v stamp="$environment/$database" <<'SQL'
CREATE SCHEMA raw;
CREATE TABLE raw.history (id integer PRIMARY KEY, revision integer NOT NULL, payload text NOT NULL);
INSERT INTO raw.history VALUES (1, 1, :'stamp'), (2, 2, :'stamp' || ' correction');
REVOKE ALL ON SCHEMA raw FROM PUBLIC;
SQL
    digest "$database" > "$backup_dir/$database.content"
    pg_dump --format=custom --file="$backup_dir/$database.dump" --dbname="$database"
done
(cd "$backup_dir" && sha256sum ./*.dump > SHA256SUMS)
pg_ctl -D "$source_cluster" -m fast -w stop >/dev/null

shadow_id=$(start "$shadow_cluster")
[[ $source_id != "$shadow_id" ]]
printf 'PASS MESH-REC-01 %s restore targets a separate cluster\n' "$environment"
(cd "$backup_dir" && sha256sum --quiet -c SHA256SUMS)

for database in "${databases[@]}"; do
    createdb -- "$database"
    sql -d postgres -v db="$database" <<'SQL'
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
SQL
    if [[ $database == fixture_federation ]]; then
        continue
    fi
    pg_restore --exit-on-error --dbname="$database" "$backup_dir/$database.dump"
    [[ "$(digest "$database")" == "$(cat "$backup_dir/$database.content")" ]]
    [[ "$(sql -d "$database" -c "SELECT count(*) FROM pg_constraint WHERE conrelid = 'raw.history'::regclass AND contype = 'p'")" == 1 ]]
    [[ "$(sql -d "$database" -c "SELECT count(*) FROM pg_namespace n, LATERAL aclexplode(n.nspacl) a WHERE n.nspname = 'raw' AND a.grantee = 0")" == 0 ]]
done
printf 'PASS MESH-REC-02 %s seven domain histories, primary keys and RAW ACLs restored\n' "$environment"
[[ "$(sql -d fixture_federation -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname = 'raw' AND c.relkind IN ('r','m')")" == 0 ]]
[[ "$(sql -d postgres -c "SELECT count(*) FROM pg_database WHERE datname LIKE 'fixture_%'")" == 8 ]]
printf 'PASS MESH-REC-03 %s federation left empty for metadata replay\n' "$environment"
