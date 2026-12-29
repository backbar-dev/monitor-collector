#!/usr/bin/env bash
# measure.sh: run the collector repeatedly in a Linux container against the
# Docker host's real /proc, cgroup tree and container metadata, and the
# fixture evidence, and print what each run cost.
#
#   scripts/measure.sh [RESULTS_XML] [RUNS] [HOST_ROOT]
#
# RESULTS_XML replaces the fixture scan with a full one (a `make cis-scan`
# report's results.xml, about 9 MB), which is what a real host parses.
# HOST_ROOT is a folder laid out like a server's root folder (var/lib/dpkg,
# var/log/apt, var/lib/backbar-monitor/host-records). With it, detailed
# publishing is on. The container gets one processor.
# Needs Docker. Writes nothing outside a temporary folder.
set -euo pipefail
cd "$(dirname "$0")/.."
results=${1:-}
runs=${2:-10}
host_root=${3:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
arch=$(docker info --format '{{.Architecture}}')
case $arch in aarch64|arm64) goarch=arm64 ;; *) goarch=amd64 ;; esac
GOOS=linux GOARCH=$goarch CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$work/monitor-collector" ./cmd/monitor-collector
cp -R testdata/evidence "$work/evidence"
[[ -n $results ]] && cp "$results" "$work/evidence/cis-scan/results.xml"
cp scripts/measure.json "$work/collector.json"
mkdir -p "$work/out" "$work/root"
if [[ -n $host_root ]]; then
  cp -R "$host_root/." "$work/root/"
  python3 - "$work/collector.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
c.setdefault("publish", {})["details"] = True
c["sources"]["host_root"] = "/host/root"
json.dump(c, open(sys.argv[1], "w"))
PY
fi
docker run --rm --cpus 1 --memory 512m \
  -v "$work/monitor-collector:/usr/local/bin/monitor-collector:ro" \
  -v "$work/collector.json:/etc/collector.json:ro" \
  -v "$work/evidence:/evidence:ro" \
  -v /sys/fs/cgroup:/host/cgroup:ro \
  -v /var/lib/docker/containers:/host/docker/containers:ro \
  -v "$work/root:/host/root:ro" \
  -v "$work/out:/out" \
  ubuntu:24.04 bash -c '
    TIMEFORMAT="wall %R s, user %U s, sys %S s"
    for i in $(seq 1 '"$runs"'); do
      { time monitor-collector -config /etc/collector.json >/dev/null; } 2>&1 | sed "s/^/run $i: /"
      sleep 2
    done'
python3 - "$work/out/public/current/summary.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
c = s["collector"]["cost"]
print(f"last run's own measure (getrusage): cpu {c['cpu_ms']} ms, peak RSS {c['max_rss_mib']} MiB, wall {c['wall_ms']} ms")
PY
du -sh "$work/out/public/current/" "$work/out/state" | sed "s#$work/##"
