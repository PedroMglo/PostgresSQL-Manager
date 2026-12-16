#!/bin/bash
set -euo pipefail
umask 077

environment=${1:?expected dev or prd}
case "$environment" in
    dev) other_environment=prd ;;
    prd) other_environment=dev ;;
    *) exit 2 ;;
esac
core_reader=core_reader_$environment
telemetry_reader=telemetry_reader_$environment
export PGHOST=/scratch/socket PGDATABASE=postgres PGUSER=postgres LC_ALL=C
export PGOPTIONS='-c statement_timeout=5000 -c lock_timeout=1500'
export FIXTURE_CORE_PASSWORD FIXTURE_TELEMETRY_PASSWORD
FIXTURE_CORE_PASSWORD=$(openssl rand -hex 24)
FIXTURE_TELEMETRY_PASSWORD=$(openssl rand -hex 24)

mkdir "$PGHOST"
initdb --pgdata=/scratch/data --auth-local=trust --auth-host=scram-sha-256 --no-locale >/dev/null
openssl req -new -x509 -newkey rsa:2048 -noenc -days 1 \
    -keyout /scratch/server.key -out /scratch/server.crt -subj "/CN=fixture-$environment" \
    -addext 'subjectAltName=IP:127.0.0.1' 2>/scratch/openssl.log
cat > /scratch/data/pg_hba.conf <<HBA
local   all         postgres             trust
hostssl core        $core_reader         127.0.0.1/32 scram-sha-256
hostssl telemetry   $telemetry_reader    127.0.0.1/32 scram-sha-256
host    all         all                  127.0.0.1/32 reject
HBA
cat >> /scratch/data/postgresql.conf <<CONF
listen_addresses = '127.0.0.1'
unix_socket_directories = '$PGHOST'
ssl = on
ssl_cert_file = '/scratch/server.crt'
ssl_key_file = '/scratch/server.key'
CONF
trap 'pg_ctl -D /scratch/data -m fast -w stop >/dev/null' EXIT
pg_ctl -D /scratch/data -l /scratch/postgres.log -w start >/dev/null

sql() {
    psql -X -qAt -v ON_ERROR_STOP=1 -v VERBOSITY=verbose "$@"
}

remote_core() {
    PGHOST=127.0.0.1 PGSSLMODE=verify-full PGSSLROOTCERT=/scratch/server.crt \
        PGPASSWORD="$FIXTURE_CORE_PASSWORD" sql -U "$core_reader" -d core "$@"
}

expect_error() {
    local check=$1 pattern=$2 message
    shift 2
    if message=$("$@" 2>&1) || ! grep -Eq "$pattern" <<< "$message"; then
        printf 'FAIL %s\n%s\n' "$check" "$message" >&2
        return 1
    fi
    printf 'PASS %s\n' "$check"
}

compare() {
    local check=$1 actual=$2 expected=$3
    if [[ "$actual" != "$expected" ]]; then
        printf 'FAIL %s\n' "$check" >&2
        return 1
    fi
    printf 'PASS %s\n' "$check"
}

sql -v core_reader="$core_reader" -v telemetry_reader="$telemetry_reader" <<'SQL'
\getenv core_password FIXTURE_CORE_PASSWORD
\getenv telemetry_password FIXTURE_TELEMETRY_PASSWORD
CREATE ROLE :"core_reader" LOGIN PASSWORD :'core_password';
CREATE ROLE :"telemetry_reader" LOGIN PASSWORD :'telemetry_password';
CREATE ROLE federation_owner NOLOGIN;
CREATE ROLE publisher NOLOGIN;
CREATE ROLE consumer NOLOGIN;
CREATE ROLE unrelated NOLOGIN;
CREATE DATABASE core;
CREATE DATABASE telemetry;
CREATE DATABASE consumer;
CREATE DATABASE federation;
REVOKE ALL ON DATABASE core, telemetry, consumer, federation FROM PUBLIC;
GRANT CONNECT ON DATABASE core TO :"core_reader";
GRANT CONNECT ON DATABASE telemetry TO :"telemetry_reader";
GRANT CONNECT ON DATABASE federation TO consumer;
SQL
sql -d core -v reader="$core_reader" -v scale=2 -f /fixture/producer.sql
sql -d telemetry -v reader="$telemetry_reader" -v scale=3 -f /fixture/producer.sql
sql -d federation -v core_reader="$core_reader" -v telemetry_reader="$telemetry_reader" \
    -f /fixture/federation.sql

version=$(sql -c 'SHOW server_version_num')
[[ $version -ge 180000 && $version -lt 190000 ]]
printf 'environment=%s postgres_version_num=%s\n' "$environment" "$version"
fingerprint=$(sql -c 'SELECT system_identifier FROM pg_control_system()' | sha256sum)
printf 'system_fingerprint=%s\n' "${fingerprint%% *}"

query='SELECT id, core_quantity, telemetry_quantity FROM api.joined_events_v1 WHERE id BETWEEN 100 AND 110 ORDER BY id'
baseline=$(sql -d consumer -c 'SELECT id, id * 2, id * 3 FROM generate_series(100, 110, 2) AS id')
consumer_sql() {
    sql -d federation -c 'SET ROLE consumer' -c "$1"
}
compare 'cross-database JOIN equals synthetic baseline' "$(consumer_sql "$query")" "$baseline"
compare 'explicit publisher RLS excludes the unpublished rows' \
    "$(consumer_sql 'SELECT count(*) FROM api.joined_events_v1')" 500
compare 'source authentication uses TLS' \
    "$(remote_core -c 'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()')" t

plan=$(consumer_sql "EXPLAIN (ANALYZE, BUFFERS, VERBOSE) $query")
awk '/Remote SQL:|Foreign Scan|Buffers:|Planning Time:|Execution Time:/ { print }' <<< "$plan"
compare 'bounded filter reaches the source selected by the view predicate' \
    "$(awk '/Remote SQL:.*WHERE.*100.*110/ { count++ } END { print count+0 }' <<< "$plan")" 1

scoped_plan=$(sql -d federation -c 'SET ROLE federation_owner' -c "
    EXPLAIN (VERBOSE) SELECT c.id, c.quantity, t.quantity
    FROM core_dp.events c JOIN telemetry_dp.events t USING (id)
    WHERE c.id BETWEEN 100 AND 110 AND t.id BETWEEN 100 AND 110")
compare 'explicit bounds reach both sources' \
    "$(awk '/Remote SQL:.*WHERE.*100.*110/ { count++ } END { print count+0 }' <<< "$scoped_plan")" 2

connections=$(sql -d federation <<'SQL'
SET ROLE consumer;
SELECT count(*) FROM api.joined_events_v1;
RESET ROLE;
SELECT array_agg(remote_backend_pid ORDER BY server_name) AS session_pids
FROM postgres_fdw_get_connections() WHERE valid \gset
SET ROLE consumer;
SELECT count(*) FROM api.joined_events_v1;
RESET ROLE;
SELECT count(*), coalesce(array_agg(remote_backend_pid ORDER BY server_name) = :'session_pids'::int[], false)
FROM postgres_fdw_get_connections() WHERE valid;
SQL
)
compare 'each consumer backend reuses the same two source connections' "$connections" $'500\n500\n2|t'

# Each transaction must see the reproducible six-row result.
cat > /scratch/join.pgbench <<'SQL'
SET ROLE consumer;
SELECT 1 / (count(*) = 6)::int FROM api.joined_events_v1 WHERE id BETWEEN 100 AND 110;
SQL
benchmark=$(pgbench -n -c 8 -j 4 -t 8 -r -f /scratch/join.pgbench federation 2>&1)
awk '/number of transactions actually processed|number of failed transactions|latency average|^tps =/ { print }' <<< "$benchmark"
[[ "$benchmark" == *'number of transactions actually processed: 64/64'* ]]
[[ "$benchmark" == *'number of failed transactions: 0 '* ]]
printf 'PASS concurrent federation queries match baseline row counts\n'

denied='ERROR: +42501:'
expect_error 'consumer cannot read unmapped relations' "$denied" \
    consumer_sql 'SELECT * FROM core_dp.events'
expect_error 'unrelated role cannot read published federation view' "$denied" \
    sql -d federation -c 'SET ROLE unrelated' -c "${query}"
expect_error 'consumer cannot register a foreign server' "$denied" \
    consumer_sql 'CREATE SERVER unrelated_source FOREIGN DATA WRAPPER postgres_fdw'
expect_error 'consumer cannot create a user mapping' "$denied" \
    consumer_sql 'CREATE USER MAPPING FOR CURRENT_USER SERVER core_source'
expect_error 'source reader cannot read RAW' "$denied" remote_core -c 'SELECT * FROM raw.events'
expect_error 'source reader cannot write published rows' "$denied" \
    remote_core -c 'DELETE FROM published.events_v1 WHERE id = 100'
expect_error 'source reader cannot truncate RAW' "$denied" remote_core -c 'TRUNCATE raw.events'
expect_error 'FDW rejects writes even for its local owner' 'ERROR: +55000:' \
    sql -d federation -c 'SET ROLE federation_owner' -c 'DELETE FROM core_dp.events WHERE id = 100'
expect_error 'FDW rejects TRUNCATE even for its local owner' 'ERROR: +55000:' \
    sql -d federation -c 'SET ROLE federation_owner' -c 'TRUNCATE core_dp.events'
expect_error 'other environment role is rejected by HBA' 'pg_hba.conf rejects connection' \
    env PGHOST=127.0.0.1 PGSSLMODE=verify-full PGSSLROOTCERT=/scratch/server.crt \
    psql -X -U "core_reader_$other_environment" -d core -c 'SELECT 1'
sql -d federation -c "ALTER SERVER core_source OPTIONS (SET host 'wrong.invalid', ADD hostaddr '127.0.0.1')"
expect_error 'FDW verify-full rejects the wrong endpoint name' 'does not match host name' consumer_sql "$query"
sql -d federation -c "ALTER SERVER core_source OPTIONS (SET host '127.0.0.1', DROP hostaddr)"

compare 'federation contains only virtual user relations' \
    "$(sql -d federation -c "
        SELECT string_agg(relkind, '' ORDER BY relkind) FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema'")" ffv
compare 'no mapping is granted to PUBLIC' \
    "$(sql -d federation -c 'SELECT count(*) FROM pg_user_mapping WHERE umuser = 0')" 0
for database in core telemetry consumer; do
    compare "$database has no foreign tables" \
        "$(sql -d "$database" -c 'SELECT count(*) FROM pg_foreign_table')" 0
done

# Keep the client and its cached remote connections alive across revocation.
sql -d federation > /scratch/live.out 2>/scratch/live.err <<'SQL' &
SET ROLE consumer;
SELECT count(*) FROM api.joined_events_v1;
\! touch /scratch/session-ready
\! timeout 10 bash -c 'until test -f /scratch/grant-revoked; do sleep .05; done'
SELECT count(*) FROM api.joined_events_v1;
SQL
live_session=$!
timeout 10 bash -c 'until test -f /scratch/session-ready; do sleep .05; done'
sql -d core -v core_reader="$core_reader" <<'SQL'
REVOKE SELECT ON published.events_v1 FROM :"core_reader";
SQL
touch /scratch/grant-revoked
if wait "$live_session" || ! grep -Eq "$denied" /scratch/live.err; then
    printf 'FAIL cached connection kept reading after grant withdrawal\n' >&2
    exit 1
fi
compare 'existing federation client read once before grant withdrawal' "$(cat /scratch/live.out)" 500
expect_error 'remote grant withdrawal blocks federation in a new session' "$denied" consumer_sql "$query"
sql -d core -v core_reader="$core_reader" <<'SQL'
GRANT SELECT ON published.events_v1 TO :"core_reader";
ALTER VIEW published.events_v1 RENAME TO candidate_events_v2;
SQL
expect_error 'incompatible upstream relation fails closed' 'ERROR: +42P01:' consumer_sql "$query"
sql -d core -c 'ALTER VIEW published.candidate_events_v2 RENAME TO events_v1'
compare 'published interface restored after upstream drift' "$(consumer_sql "$query")" "$baseline"

sql -c 'ALTER DATABASE core ALLOW_CONNECTIONS false'
expect_error 'source outage fails closed' 'database .* is not currently accepting connections' consumer_sql "$query"
sql -c 'ALTER DATABASE core ALLOW_CONNECTIONS true'
compare 'query resumes after source returns' "$(consumer_sql "$query")" "$baseline"

sql -d core > /scratch/lock.out 2>/scratch/lock.err <<'SQL' &
BEGIN;
LOCK TABLE raw.events IN ACCESS EXCLUSIVE MODE;
\! touch /scratch/source-locked
\! timeout 10 bash -c 'until test -f /scratch/source-unlock; do sleep .05; done'
COMMIT;
SQL
lock_session=$!
timeout 10 bash -c 'until test -f /scratch/source-locked; do sleep .05; done'
timeout_status=0
expect_error 'consumer timeout cancels a query waiting at the source' 'ERROR: +57014:' \
    sql -d federation -c 'SET ROLE consumer' -c 'SET statement_timeout = 500' -c "$query" \
    || timeout_status=$?
touch /scratch/source-unlock
wait "$lock_session"
[[ $timeout_status == 0 ]]
compare 'query resumes after source contention clears' "$(consumer_sql "$query")" "$baseline"

FIXTURE_CORE_PASSWORD=$(openssl rand -hex 24)
sql -v core_reader="$core_reader" <<'SQL'
\getenv password FIXTURE_CORE_PASSWORD
ALTER ROLE :"core_reader" PASSWORD :'password';
SQL
expect_error 'stale mapping password is rejected in a new session' 'password authentication failed' \
    consumer_sql "$query"
sql -d federation <<'SQL'
\getenv password FIXTURE_CORE_PASSWORD
ALTER USER MAPPING FOR federation_owner SERVER core_source OPTIONS (SET password :'password');
SQL
compare 'rotated mapping restores the same visible results' "$(consumer_sql "$query")" "$baseline"

# Replay metadata in a fresh database while producers remain online.
sql -c 'CREATE DATABASE federation_rebuilt' \
    -c 'REVOKE ALL ON DATABASE federation_rebuilt FROM PUBLIC' \
    -c 'GRANT CONNECT ON DATABASE federation_rebuilt TO consumer'
sql -d federation_rebuilt -v core_reader="$core_reader" -v telemetry_reader="$telemetry_reader" \
    -f /fixture/federation.sql
compare 'rebuilt federation reads the same producer data' \
    "$(sql -d federation_rebuilt -c 'SET ROLE consumer' -c "$query")" "$baseline"
expect_error 'rebuilt federation preserves least privilege' "$denied" \
    sql -d federation_rebuilt -c 'SET ROLE unrelated' -c "$query"

source /fixture/projection/run.sh
