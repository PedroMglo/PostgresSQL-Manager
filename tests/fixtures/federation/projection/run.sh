# Sourced by the isolated federation fixture after the original checks.
sql -d core -v reader="$core_reader" -f /fixture/projection/source.sql
sql -d telemetry -v reader="$telemetry_reader" -f /fixture/projection/source.sql
sql -d federation -f /fixture/projection/federation.sql
sql -d consumer -f /fixture/projection/destination.sql

project_batch() {
    local asset_to=$1 observation_to=$2 asset_from observation_from
    asset_from=$(sql -d consumer -c "SELECT revision FROM refs.checkpoint WHERE interface = 'core-v1'") || return
    observation_from=$(sql -d consumer -c "SELECT revision FROM refs.checkpoint WHERE interface = 'telemetry-v1'") || return
    if [[ $asset_from == "$asset_to" && $observation_from == "$observation_to" ]]; then
        printf 'NO_OP\n'
        return
    fi

    consumer_sql "COPY (
      SELECT revision, entity_id, parent_id, observed_on, quantity, tombstone
      FROM api.core_revisions_v1 WHERE revision > $asset_from AND revision <= $asset_to
    ) TO STDOUT WITH (FORMAT csv)" > /scratch/assets.csv || return
    consumer_sql "COPY (
      SELECT revision, entity_id, parent_id, observed_on, quantity, tombstone
      FROM api.telemetry_revisions_v1 WHERE revision > $observation_from AND revision <= $observation_to
    ) TO STDOUT WITH (FORMAT csv)" > /scratch/observations.csv || return

    sql -d consumer -v asset_from="$asset_from" -v asset_to="$asset_to" \
      -v observation_from="$observation_from" -v observation_to="$observation_to" \
      -f /fixture/projection/merge.sql || return
    printf 'COMMITTED\n'
}

sql -d core -c "INSERT INTO raw.revisions VALUES (1, 10, NULL, '2026-01-01', 0, false)"
sql -d telemetry -c "INSERT INTO raw.revisions VALUES (1, 50, 10, '2026-04-01', 100, false)"
compare 'PROJ-01 first projection commits' "$(project_batch 1 1)" COMMITTED
compare 'PROJ-02 replay is a no-op' "$(project_batch 1 1)" NO_OP
expect_error 'PROJ-03 rejects an incomplete publication range' 'incomplete or stale publication range' project_batch 1 2

sql -d core -c "INSERT INTO raw.revisions VALUES (2, 10, NULL, '2026-05-01', 0, true)"
sql -d telemetry -c "INSERT INTO raw.revisions VALUES
    (2, 50, 10, '2026-03-01', 90, false),
    (3, 51, 11, '2026-04-01', 50, false)"
expect_error 'PROJ-04 a missing dimension fails the local FK' 'ERROR: +23503:' project_batch 2 3
compare 'PROJ-05 partial destination merge leaves both cursors intact' \
    "$(sql -d consumer -c 'SELECT sum(revision) FROM refs.checkpoint')" 2
compare 'PROJ-06 old publication survives a failed merge' \
    "$(sql -d consumer -c 'SELECT retired, quantity FROM refs.assets JOIN refs.observations ON assets.id = observations.asset_id')" 'f|100'

sql -d core -c "INSERT INTO raw.revisions VALUES (3, 11, NULL, '2026-02-01', 0, false)"
compare 'PROJ-07 retry after dimension delivery commits' "$(project_batch 3 3)" COMMITTED
compare 'PROJ-08 late correction keeps the same observation identity' \
    "$(sql -d consumer -c "SELECT id, observed_on, quantity, source_revision FROM refs.observations WHERE id = 50")" '50|2026-03-01|90|2'
compare 'PROJ-09 retired identity remains referencable' \
    "$(sql -d consumer -c 'SELECT retired FROM refs.assets WHERE id = 10')" t
sql -d telemetry -c "INSERT INTO raw.revisions VALUES (4, 51, 11, '2026-04-01', 50, true)"
compare 'PROJ-10 tombstone commits without deleting history at source' "$(project_batch 3 4)" COMMITTED
compare 'PROJ-11 active totals exclude withdrawn observations' \
    "$(sql -d consumer -c 'SELECT count(*), sum(quantity) FROM refs.observations WHERE NOT withdrawn')" '1|90'
