#!/bin/bash
set -euo pipefail
umask 077

export PGUSER=postgres PGHOST=/scratch PGPORT=5432
source_cluster=/scratch/source
archive=/scratch/archive
base=/scratch/base
restored=/scratch/restored
missing=/scratch/missing
cutoff=mesh_before_partial_publish

trap 'for cluster in "$source_cluster" "$restored" "$missing"; do
          pg_ctl -D "$cluster" -m fast stop >/dev/null 2>&1 || true
      done' EXIT

sql() {
    psql -X -qAt -v ON_ERROR_STOP=1 "$@"
}

wait_archived() {
    local segment=$1
    for _attempt in {1..50}; do
        if [[ -f $archive/$segment ]] && cmp -s "$source_cluster/pg_wal/$segment" "$archive/$segment"; then
            return 0
        fi
        sleep 0.2
    done
    printf 'Missing WAL segment in fixture archive: %s\n' "$segment" >&2
    return 1
}

prepare_restore() {
    local cluster=$1 archive_dir=$2
    cp -a "$base" "$cluster"
    cat >> "$cluster/postgresql.auto.conf" <<EOF
archive_mode = 'off'
restore_command = 'cp $archive_dir/%f %p'
recovery_target_name = '$cutoff'
recovery_target_timeline = 'current'
recovery_target_action = 'pause'
EOF
    touch "$cluster/recovery.signal"
}

mkdir "$archive" /scratch/empty
initdb -D "$source_cluster" --auth=trust --no-locale >/dev/null
cat >> "$source_cluster/postgresql.conf" <<EOF
listen_addresses = ''
unix_socket_directories = '$PGHOST'
archive_mode = 'on'
archive_command = 'cp %p $archive/%f'
EOF
pg_ctl -D "$source_cluster" -l /scratch/source.log -w -t 15 start >/dev/null

for database in fixture_publication fixture_checkpoint; do
    createdb -- "$database"
    sql -d "$database" <<'SQL'
CREATE TABLE history (revision integer PRIMARY KEY, digest text NOT NULL);
INSERT INTO history VALUES (1, 'baseline');
SQL
done
pg_basebackup -D "$base" --wal-method=stream --checkpoint=fast --no-password
pg_verifybackup "$base"

for database in fixture_publication fixture_checkpoint; do
    sql -d "$database" -c "INSERT INTO history VALUES (2, 'committed')"
done
cutoff_segment=$(sql -d postgres -v cutoff="$cutoff" <<'SQL'
SELECT pg_walfile_name(pg_create_restore_point(:'cutoff'));
SQL
)
sql -d postgres -c 'SELECT pg_switch_wal()' >/dev/null
sql -d fixture_publication -c "INSERT INTO history VALUES (3, 'partial-publish')"
later_segment=$(sql -d postgres -c 'SELECT pg_walfile_name(pg_current_wal_insert_lsn())')
[[ $cutoff_segment != "$later_segment" ]]
sql -d postgres -c 'SELECT pg_switch_wal()' >/dev/null
wait_archived "$cutoff_segment"
wait_archived "$later_segment"

prepare_restore "$missing" /scratch/empty
if pg_ctl -D "$missing" -l /scratch/missing.log -o '-p 55438' -w -t 15 start >/dev/null 2>&1; then
    printf 'Recovery without the requested WAL chain unexpectedly started\n' >&2
    exit 1
fi
[[ $(< /scratch/missing.log) == *'recovery ended before configured recovery target was reached'* ]]
printf 'PASS MESH-PITR-01 recovery refused the missing WAL chain\n'

prepare_restore "$restored" "$archive"
pg_ctl -D "$restored" -l /scratch/restored.log -o '-p 55439' -w -t 15 start >/dev/null
for _attempt in {1..30}; do
    if [[ $(sql -p 55439 -d postgres -c 'SELECT pg_get_wal_replay_pause_state()') == paused ]]; then
        break
    fi
    sleep 0.2
done
[[ $(sql -p 55439 -d postgres -c 'SELECT pg_get_wal_replay_pause_state()') == paused ]]
identity_query='SELECT system_identifier FROM pg_control_system()'
[[ $(sql -d postgres -c "$identity_query") == "$(sql -p 55439 -d postgres -c "$identity_query")" ]]

history_query="SELECT string_agg(revision::text || ':' || digest, ',' ORDER BY revision) FROM history"
for database in fixture_publication fixture_checkpoint; do
    [[ $(sql -p 55439 -d "$database" -c "$history_query") == '1:baseline,2:committed' ]]
done
[[ $(sql -d fixture_publication -c 'SELECT max(revision) FROM history') == 3 ]]
printf 'PASS MESH-PITR-02 both databases recovered to the same point before the partial publication\n'
