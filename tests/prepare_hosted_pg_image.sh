#!/usr/bin/env bash
set -euo pipefail

# Keep the persistent Docker daemons used for local and self-hosted tests untouched.
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 0
image=$1
shift
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -m 700 "$work/docker-config"
printf '{"auths":{}}\n' > "$work/docker-config/config.json"

pull_public_image() {
    env -u DOCKER_AUTH_CONFIG docker --config "$work/docker-config" --context default pull "$image"
}

if ! docker --context default image inspect "$image" >/dev/null 2>&1 &&
   ! pull_public_image > "$work/pull.log" 2>&1; then
    if ! grep -Eqi '429|too many requests|toomanyrequests|authentication required|incorrect username or password' "$work/pull.log"; then
        cat "$work/pull.log" >&2
        exit 1
    fi
    printf '%s\n' 'Docker Hub refused the public pull. Retry through its image cache with the same digest.' >&2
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
    pull_public_image
fi

if [[ $# -gt 0 ]]; then
    env -u DOCKER_AUTH_CONFIG DOCKER_CONFIG="$work/docker-config" "$@"
fi
