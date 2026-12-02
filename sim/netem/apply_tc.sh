#!/usr/bin/env bash
# Asymmetric upload bandwidth, regional RTT, jitter, and packet-drop injection
# via Linux tc/netem for Phase 8 Docker Compose containers (or --dry-run inspection).
#
# Usage:
#   ./sim/netem/apply_tc.sh [--dry-run] [--project <compose_project>] [--drop-pct <pct>]
#
# Tier Profiles (PLAN.md Section 8):
#   Tier 1 (tier1-pc-*): 150 Mbps upload, 10 ms one-way (20 ms RTT), 5 ms jitter
#   Tier 2 (tier2-pc-*):  50 Mbps upload, 10 ms one-way (20 ms RTT), 8 ms jitter
#   Tier 3 (tier3-pc-*):  15 Mbps upload, 35 ms one-way (70 ms RTT), 15 ms jitter

set -euo pipefail

DRY_RUN=0
COMPOSE_PROJECT="${COMPOSE_PROJECT:-sim}"
DROP_PCT="${DROP_PCT:-0}"
IFACE="${IFACE:-eth0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --project)
      COMPOSE_PROJECT="$2"
      shift 2
      ;;
    --drop-pct)
      DROP_PCT="$2"
      shift 2
      ;;
    --iface)
      IFACE="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

# Strictly validate CLI/env inputs before invoking nsenter/tc to prevent shell injection.
if [[ ! "$IFACE" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]]; then
  echo "Invalid interface name: $IFACE" >&2
  exit 1
fi
if [[ ! "$DROP_PCT" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
  echo "Invalid drop percentage: $DROP_PCT" >&2
  exit 1
fi
if [[ ! "$COMPOSE_PROJECT" =~ ^[a-zA-Z0-9_.-]+$ ]]; then
  echo "Invalid compose project: $COMPOSE_PROJECT" >&2
  exit 1
fi

apply_profile() {
  local service="$1"
  local rate_mbit="$2"
  local one_way_ms="$3"
  local jitter_ms="$4"
  local drop_pct="$5"

  local -a netem_args=(delay "${one_way_ms}ms" "${jitter_ms}ms" distribution normal)
  if [[ "$drop_pct" != "0" && "$drop_pct" != "0.0" ]]; then
    netem_args+=(loss "${drop_pct}%")
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] ${service} (${rate_mbit}mbit up, ${one_way_ms}ms one-way / $((one_way_ms * 2))ms RTT, ${jitter_ms}ms jitter, ${drop_pct}% drop): tc qdisc del dev ${IFACE} root; tc qdisc add dev ${IFACE} root handle 1: tbf rate ${rate_mbit}mbit burst 64kbit latency 400ms; tc qdisc add dev ${IFACE} parent 1:1 handle 10: netem ${netem_args[*]}"
    return 0
  fi

  local cid
  cid="$(docker ps -qf "label=com.docker.compose.project=${COMPOSE_PROJECT}" -f "label=com.docker.compose.service=${service}" | head -n 1)"
  if [[ -z "$cid" ]]; then
    echo "[warn] container for service ${service} not running; skipping" >&2
    return 0
  fi
  local pid
  pid="$(docker inspect -f '{{.State.Pid}}' "$cid")"
  echo "==> Applying tc/netem to ${service} (pid=${pid}, ${rate_mbit}mbit up, $((one_way_ms * 2))ms RTT, ${jitter_ms}ms jitter)"
  nsenter -t "$pid" -n tc qdisc del dev "$IFACE" root 2>/dev/null || true
  nsenter -t "$pid" -n tc qdisc add dev "$IFACE" root handle 1: tbf rate "${rate_mbit}mbit" burst 64kbit latency 400ms
  nsenter -t "$pid" -n tc qdisc add dev "$IFACE" parent 1:1 handle 10: netem "${netem_args[@]}"
}

for i in 1 2 3; do
  apply_profile "tier1-pc-${i}" 150 10 5 "$DROP_PCT"
done

for i in 1 2 3 4 5; do
  apply_profile "tier2-pc-${i}" 50 10 8 "$DROP_PCT"
done

for i in 1 2 3 4; do
  apply_profile "tier3-pc-${i}" 15 35 15 "$DROP_PCT"
done

echo "==> tc/netem shaping complete."
