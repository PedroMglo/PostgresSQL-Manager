#!/bin/bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
scratch=$(mktemp -d)
trap 'umount "$scratch/mount" 2>/dev/null || true; rm -rf -- "$scratch"' EXIT

export POSTGRES_OPS_STATE=$scratch/state
export POSTGRES_OPS_OFFSITE_MOUNT=$scratch/mount
mkdir -m 0700 "$POSTGRES_OPS_STATE" "$POSTGRES_OPS_STATE/backups" "$POSTGRES_OPS_OFFSITE_MOUNT"
mount -t tmpfs -o size=8m,mode=0700 tmpfs "$POSTGRES_OPS_OFFSITE_MOUNT"

archive=pgops-20321201T010000000000Z.gpg
source_file=$POSTGRES_OPS_STATE/backups/$archive
remote_file=$POSTGRES_OPS_OFFSITE_MOUNT/postgres-ops/$archive
printf 'synthetic ciphertext\n' > "$source_file"

expect_status() {
    local expected=$1 expected_code=$2 code=0
    shift 2
    "$root/postgresctl" backup-status "$@" > "$scratch/observed.json" || code=$?
    [[ $code == "$expected_code" ]]
    python3 -c 'import json, sys; assert json.load(sys.stdin)["independent_copy"] == sys.argv[1]' \
        "$expected" < "$scratch/observed.json"
}

expect_status MISSING 2
"$root/postgresctl" sync-offsite > /dev/null
expect_status VERIFIED 0
expect_status VERIFIED 0 --verify-offsite
printf 'PASS MESH-OFFSITE-01 independent mounted copy and full SHA-256 readback\n'

touch -m -d '2010-01-01' "$remote_file"
expect_status DRIFT 2
expect_status VERIFIED 0 --verify-offsite
"$root/postgresctl" sync-offsite > /dev/null
expect_status VERIFIED 0
printf 'invalid!! ciphertext\n' > "$source_file"
expect_status DRIFT 2 --verify-offsite
if "$root/postgresctl" sync-offsite > /dev/null 2>&1; then
    exit 1
fi
[[ $(< "$remote_file") == 'synthetic ciphertext' ]]
printf 'synthetic ciphertext\n' > "$source_file"
printf 'PASS MESH-OFFSITE-02 metadata drift, changed bytes refused, previous copy preserved\n'

umount "$POSTGRES_OPS_OFFSITE_MOUNT"
expect_status UNAVAILABLE 2
if "$root/postgresctl" sync-offsite > /dev/null 2>&1; then
    exit 1
fi
[[ ! -e $POSTGRES_OPS_OFFSITE_MOUNT/postgres-ops ]]
printf 'PASS MESH-OFFSITE-03 past receipt cannot verify an absent mount and no fallback was written\n'
