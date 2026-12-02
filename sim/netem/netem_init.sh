#!/usr/bin/env bash
# Live tc/netem helper container entrypoint for sim/docker-compose.yml.
# Resolves each simulated PC's network namespace PID via the Docker Engine API
# and applies REAL asymmetric upload bandwidth, one-way latency, and normal jitter
# via `nsenter -t <pid> -n tc qdisc ...` (never dry-run).
set -euo pipefail

COMPOSE_PROJECT="${COMPOSE_PROJECT:-sim}"
IFACE="${IFACE:-eth0}"
DROP_PCT="${DROP_PCT:-0}"
DOCKER_SOCK="${DOCKER_SOCK:-/var/run/docker.sock}"

if [[ ! "$IFACE" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]]; then
  echo "Invalid IFACE: $IFACE" >&2
  exit 1
fi
if [[ ! "$DROP_PCT" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
  echo "Invalid DROP_PCT: $DROP_PCT" >&2
  exit 1
fi

lookup_pid() {
  local service="$1"
  python3 - "$DOCKER_SOCK" "$COMPOSE_PROJECT" "$service" <<'PY'
import http.client, json, socket, sys, urllib.parse

sock_path, project, service = sys.argv[1], sys.argv[2], sys.argv[3]

class UnixHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(sock_path)

filters = json.dumps({
    "label": [
        f"com.docker.compose.project={project}",
        f"com.docker.compose.service={service}",
    ]
})
conn = UnixHTTPConnection("localhost")
conn.request("GET", f"/containers/json?filters={urllib.parse.quote(filters)}")
resp = conn.getresponse()
containers = json.loads(resp.read().decode("utf-8"))
if not containers:
    sys.exit(1)
cid = containers[0]["Id"]
conn.request("GET", f"/containers/{cid}/json")
info = json.loads(conn.getresponse().read().decode("utf-8"))
pid = info.get("State", {}).get("Pid", 0)
if not pid:
    sys.exit(1)
print(pid)
PY
}

apply_live_tc() {
  local service="$1"
  local rate_mbit="$2"
  local one_way_ms="$3"
  local jitter_ms="$4"

  local pid=""
  for _ in $(seq 1 30); do
    if pid="$(lookup_pid "$service" 2>/dev/null)" && [[ -n "$pid" ]]; then
      break
    fi
    sleep 0.5
  done
  if [[ -z "$pid" ]]; then
    echo "ERROR: timed out waiting for running container service=${service} (project=${COMPOSE_PROJECT})" >&2
    exit 1
  fi

  local -a netem_args=(delay "${one_way_ms}ms" "${jitter_ms}ms" distribution normal)
  if [[ "$DROP_PCT" != "0" && "$DROP_PCT" != "0.0" ]]; then
    netem_args+=(loss "${DROP_PCT}%")
  fi

  echo "==> Applying REAL tc/netem to ${service} (pid=${pid}, ${rate_mbit}mbit up, $((one_way_ms * 2))ms RTT, ${jitter_ms}ms jitter)"
  nsenter -t "$pid" -n tc qdisc del dev "$IFACE" root 2>/dev/null || true
  nsenter -t "$pid" -n tc qdisc add dev "$IFACE" root handle 1: tbf rate "${rate_mbit}mbit" burst 64kbit latency 400ms
  nsenter -t "$pid" -n tc qdisc add dev "$IFACE" parent 1:1 handle 10: netem "${netem_args[@]}"

  # Verify both tbf and netem qdiscs are live on the container's interface!
  local qdisc_out
  qdisc_out="$(nsenter -t "$pid" -n tc qdisc show dev "$IFACE")"
  echo "$qdisc_out"
  grep -q "qdisc tbf" <<<"$qdisc_out"
  grep -q "qdisc netem" <<<"$qdisc_out"
}

for i in 1 2 3; do
  apply_live_tc "tier1-pc-${i}-mesh" 150 10 5
done

for i in 1 2 3 4 5; do
  apply_live_tc "tier2-pc-${i}-mesh" 50 10 8
done

for i in 1 2 3 4; do
  apply_live_tc "tier3-pc-${i}-mesh" 15 35 15
done

echo "==> Live tc/netem shaping verified across all 12 simulated PC namespaces."
