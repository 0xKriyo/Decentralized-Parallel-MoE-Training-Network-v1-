#!/usr/bin/env bash
# Phase 7 Docker Rootless Container Security Smoke Runner
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE_TAG="dmoe-worker-rootless:phase7"
NET_NAME="dmoe-phase7-isolated"

echo "==> Building hardened rootless worker image ($IMAGE_TAG)..."
docker build -f "$WORKER_DIR/Dockerfile.rootless" -t "$IMAGE_TAG" "$WORKER_DIR"

cleanup() {
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create --internal "$NET_NAME" >/dev/null

echo "==> Running in-container security smoke test (read-only rootfs, --cap-drop=ALL, no-new-privileges, 256m cgroup limit, internal-only netns)..."
docker run --rm \
  --user 10001:10001 \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
  --cap-drop=ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 128 \
  --memory 256m \
  --memory-swap 256m \
  --cpus 1.0 \
  --network "$NET_NAME" \
  "$IMAGE_TAG" \
  --mode security-smoke

echo "==> Phase 7 Docker container security smoke test PASSED."
