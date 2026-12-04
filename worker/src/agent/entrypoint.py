"""Hardened rootless worker container entrypoint wired to the Go Raft coordinator
(mTLS/Ed25519 gRPC), local Rust `mesh-daemon` (Unix-domain socket gRPC), and the
thermal/VRAM/cgroup RAM watchdog.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from agent.runtime import StandaloneWorkerDaemon, WorkerDaemonConfig
from agent.security_smoke import run_all_checks


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="dmoe hardened rootless worker entrypoint")
    parser.add_argument(
        "--mode",
        choices=["daemon", "security-smoke"],
        default=os.environ.get("DMOE_WORKER_MODE", "daemon"),
    )
    parser.add_argument("--scratch-dir", default=os.environ.get("DMOE_SCRATCH_DIR", "/tmp/dmoe-scratch"))
    parser.add_argument("--checkpoint-dir", default=os.environ.get("DMOE_CHECKPOINT_DIR", ""))
    parser.add_argument("--coordinator-addr", default=os.environ.get("DMOE_COORDINATOR_ADDR", ""))
    parser.add_argument(
        "--coordinator-server-name",
        default=os.environ.get("DMOE_COORDINATOR_SERVER_NAME", "localhost"),
    )
    parser.add_argument(
        "--coordinator-pub-key-hex",
        default=os.environ.get("DMOE_COORD_PUBKEY_HEX", ""),
    )
    parser.add_argument(
        "--mock-drand-pub-key-hex",
        default=os.environ.get("DMOE_MOCK_DRAND_PUBKEY_HEX", ""),
    )
    parser.add_argument("--tls-ca", default=os.environ.get("DMOE_TLS_CA", ""))
    parser.add_argument("--tls-cert", default=os.environ.get("DMOE_TLS_CERT", ""))
    parser.add_argument("--tls-key", default=os.environ.get("DMOE_TLS_KEY", ""))
    parser.add_argument("--mesh-uds", default=os.environ.get("DMOE_MESH_UDS", ""))
    parser.add_argument("--seed-file", default=os.environ.get("DMOE_WORKER_SEED_FILE", ""))
    parser.add_argument("--seed-hex", default=os.environ.get("DMOE_WORKER_SEED_HEX", ""))
    parser.add_argument("--iroh-node-id", default=os.environ.get("DMOE_IROH_NODE_ID", ""))
    parser.add_argument("--region", default=os.environ.get("DMOE_REGION", "us-east"))
    parser.add_argument("--asn", type=int, default=int(os.environ.get("DMOE_ASN", "65001")))
    parser.add_argument("--ip-prefix", default=os.environ.get("DMOE_IP_PREFIX", "198.51.100.1"))
    parser.add_argument("--gpu-arch", default=os.environ.get("DMOE_GPU_ARCH", "cpu"))
    parser.add_argument("--vram-mb", type=int, default=int(os.environ.get("DMOE_VRAM_MB", "24576")))
    parser.add_argument(
        "--system-ram-mb", type=int, default=int(os.environ.get("DMOE_SYSTEM_RAM_MB", "65536"))
    )
    parser.add_argument(
        "--upload-mbps", type=float, default=float(os.environ.get("DMOE_UPLOAD_MBPS", "150.0"))
    )
    parser.add_argument(
        "--rtt-ms", type=float, default=float(os.environ.get("DMOE_RTT_MS", "15.0"))
    )
    parser.add_argument(
        "--jitter-ms", type=float, default=float(os.environ.get("DMOE_JITTER_MS", "3.0"))
    )
    parser.add_argument(
        "--bench-latency-ms",
        type=float,
        default=float(os.environ.get("DMOE_BENCH_LATENCY_MS", "40.0")),
    )
    parser.add_argument("--watchdog-interval", type=float, default=1.0)
    parser.add_argument(
        "--max-gpu-temp-c", type=float, default=float(os.environ.get("DMOE_MAX_GPU_TEMP_C", "83.0"))
    )
    parser.add_argument("--max-vram-mb", type=float, default=None)
    parser.add_argument("--max-ram-mb", type=float, default=None)
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        default=float(os.environ.get("DMOE_HEARTBEAT_INTERVAL_SEC", "1.0")),
    )
    parser.add_argument(
        "--round-duration-override",
        type=float,
        default=float(os.environ.get("DMOE_ROUND_DURATION_OVERRIDE_SEC", "0.0")),
    )
    parser.add_argument(
        "--grace-override",
        type=float,
        default=float(os.environ.get("DMOE_GRACE_OVERRIDE_SEC", "0.0")),
    )
    parser.add_argument(
        "--step-delay-sec",
        type=float,
        default=float(os.environ.get("DMOE_STEP_DELAY_SEC", "0.0")),
    )
    parser.add_argument(
        "--gossip-collect-sec",
        type=float,
        default=float(os.environ.get("DMOE_GOSSIP_COLLECT_SEC", "1.5")),
    )
    parser.add_argument("--run-seconds", type=float, default=0.0)
    parser.add_argument("--max-rounds", type=int, default=0)
    parser.add_argument("--device", default=os.environ.get("DMOE_DEVICE", "cpu"))
    return parser


def run_worker_daemon(args: argparse.Namespace) -> int:
    cfg = WorkerDaemonConfig(
        scratch_dir=args.scratch_dir,
        checkpoint_dir=args.checkpoint_dir,
        coordinator_addr=args.coordinator_addr,
        coordinator_server_name=args.coordinator_server_name,
        coordinator_pub_key_hex=args.coordinator_pub_key_hex,
        mock_drand_pub_key_hex=args.mock_drand_pub_key_hex,
        tls_ca_file=args.tls_ca,
        tls_cert_file=args.tls_cert,
        tls_key_file=args.tls_key,
        mesh_uds_path=args.mesh_uds,
        seed_file=args.seed_file,
        seed_hex=args.seed_hex,
        iroh_node_id=args.iroh_node_id,
        region=args.region,
        asn=args.asn,
        ip_prefix=args.ip_prefix,
        gpu_arch=args.gpu_arch,
        vram_mb=args.vram_mb,
        system_ram_mb=args.system_ram_mb,
        upload_mbps=args.upload_mbps,
        rtt_ms=args.rtt_ms,
        jitter_ms=args.jitter_ms,
        bench_latency_ms=args.bench_latency_ms,
        watchdog_interval_sec=args.watchdog_interval,
        max_gpu_temp_c=args.max_gpu_temp_c,
        max_vram_mb=args.max_vram_mb,
        max_ram_mb=args.max_ram_mb,
        heartbeat_interval_sec=args.heartbeat_interval,
        round_duration_override_sec=args.round_duration_override,
        grace_override_sec=args.grace_override,
        step_delay_sec=args.step_delay_sec,
        gossip_collect_sec=args.gossip_collect_sec,
        run_seconds=args.run_seconds,
        max_rounds=args.max_rounds,
        device=args.device,
    )
    daemon = StandaloneWorkerDaemon(cfg)
    return daemon.run()


def main() -> None:
    args = build_arg_parser().parse_args()
    if args.mode == "security-smoke":
        report = run_all_checks()
        print(json.dumps(report, indent=2, sort_keys=True), flush=True)
        sys.exit(0 if report["all_passed"] else 1)
    sys.exit(run_worker_daemon(args))


if __name__ == "__main__":
    main()
