#!/usr/bin/env bash
# Compares what the collector reads from Docker's own files with what a real
# Docker answers. Needs Docker on Linux and root (sudo), because Docker's files
# are root's. Removes only the containers it starts.
set -euo pipefail
cd "$(dirname "$0")/.."
image="${IMAGE:-busybox:1.38.0}"
tmp="$(mktemp -d)"
ids=()
# shellcheck disable=SC2329  # the trap runs it
clean() { docker rm -f "${ids[@]}" >/dev/null 2>&1 || true; rm -rf "$tmp"; }
trap clean EXIT
start() { ids+=("$(docker run -d --label com.docker.compose.project=live "$@")"); }

start --label com.docker.compose.service=plain "$image" sleep 600
start --label com.docker.compose.service=confined --label org.opencontainers.image.version=1.2.3 \
  --user 65534:65534 --read-only --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true \
  --memory 32m --pids-limit 50 --health-cmd true --health-interval 2s "$image" sleep 600
start --label com.docker.compose.service=stopped "$image" true
start --label com.docker.compose.service=again "$image" sleep 600
start --label com.docker.compose.service=crashing --restart on-failure:2 "$image" sh -c 'sleep 1; exit 3'
start --label com.docker.compose.service=changed --memory 32m --memory-swap 32m "$image" sleep 600
docker restart -t 1 "${ids[3]}" >/dev/null
docker update --memory 48m --memory-swap 48m --pids-limit 40 "${ids[5]}" >/dev/null
sleep 12

docker inspect "${ids[@]}" > "$tmp/inspect.json"
CGO_ENABLED=0 go test -c -o "$tmp/live.test" ./internal/host
sudo env LIVE_DOCKER_INSPECT="$tmp/inspect.json" LIVE_DOCKER_ROOT="$(docker info -f '{{.DockerRootDir}}')" \
  "$tmp/live.test" -test.run '^TestLiveDocker$' -test.v
