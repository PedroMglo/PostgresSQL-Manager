#!/usr/bin/env bash
set -euo pipefail

# Keep the persistent Docker daemons used for local and self-hosted tests untouched.
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 0
image=$1
docker --context default image inspect "$image" >/dev/null 2>&1 && exit 0

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if docker --context default pull "$image" > "$work/pull.log" 2>&1; then
    exit 0
fi
if ! grep -Eqi '429|too many requests|toomanyrequests' "$work/pull.log"; then
    cat "$work/pull.log" >&2
    exit 1
fi

printf '%s\n' 'Docker Hub rate limited the fixture. Retry through its public image cache with the same digest.' >&2
config=/etc/docker/daemon.json
read_config() {
    if sudo test -f "$config"; then sudo cat "$config"; else printf '{}\n'; fi
}
read_config | jq --arg mirror 'https://mirror.gcr.io' '
    if (."registry-mirrors" // [] | index($mirror)) == null then
        ."registry-mirrors" = ([$mirror] + (."registry-mirrors" // []))
    else . end
' > "$work/updated.json"
sudo install -D -m 0600 "$work/updated.json" "$config"
sudo systemctl restart docker.service
docker --context default pull "$image"
