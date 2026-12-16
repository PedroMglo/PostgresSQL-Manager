#!/bin/sh
# Run inside the approved PostgreSQL image without a network or server.
set -eu
umask 077
profile=$1
expected_bind=$2
root=/bootstrap
cluster="$root/18/docker"
marker=.postgresql-manager-bootstrap

case "$profile" in dev | prd) ;; *) exit 64 ;; esac
[ "$(stat -c '%d:%i' "$root")" = "$expected_bind" ] || exit 78
[ ! -L "$root/.bootstrap.lock" ] || exit 78
exec 9>"$root/.bootstrap.lock"
flock -n 9 || exit 75

if [ -d "$cluster" ]; then
    [ ! -L "$root/18" ] && [ ! -L "$cluster" ] && [ ! -L "$cluster/$marker" ] || exit 78
    [ -s "$cluster/global/pg_control" ] && [ "$(cat "$cluster/PG_VERSION")" = 18 ] || exit 78
    [ "$(cat "$cluster/$marker")" = "$profile" ] || exit 78
    result=ALREADY_INITIALIZED
else
    # An unowned destination or an incomplete attempt requires review, not overwrite.
    [ -z "$(find "$root" -mindepth 1 -maxdepth 1 ! -name '.bootstrap.lock' -print -quit)" ] || exit 78
    [ "$(initdb --version | awk '{print $NF}' | cut -d. -f1)" = 18 ] || exit 78
    stage=$(mktemp -d "$root/.bootstrap.XXXXXXXX")
    chown postgres:postgres "$stage"
    install -o postgres -g postgres -m 0600 /run/bootstrap-input/postgres_password /run/bootstrap-tmp/password
    gosu postgres initdb -D "$stage" --username=postgres --encoding=UTF8 \
        --auth-local=peer --auth-host=scram-sha-256 --pwfile=/run/bootstrap-tmp/password >/dev/null
    rm -f /run/bootstrap-tmp/password
    cat > "$stage/pg_hba.conf" <<'HBA'
local   all           postgres   peer
local   all           all        reject
host    all           all        all   reject
host    replication   all        all   reject
HBA
    printf "\n# Ativar interfaces apenas por configuração revista.\nlisten_addresses = ''\n" >> "$stage/postgresql.conf"
    printf '%s\n' "$profile" > "$stage/$marker"
    chown postgres:postgres "$stage/$marker"
    install -d -m 0711 "$root/18"
    mv -T --no-clobber "$stage" "$cluster"
    [ ! -e "$stage" ] || exit 78
    sync -f "$root/18"
    result=INITIALIZED
fi

system_id=$(LC_ALL=C pg_controldata "$cluster" | awk -F ': *' '/^Database system identifier:/ {print $2}')
[ -n "$system_id" ] || exit 78
printf '%s %s\n' "$result" "$system_id"
