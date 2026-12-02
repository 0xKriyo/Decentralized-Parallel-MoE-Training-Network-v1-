"""Hardened rootless worker container entrypoint with thermal/VRAM/RAM watchdog."""

from __future__ import annotations

import argparse
import os
import pathlib
import signal
import sys
import threading
import time

from agent.security_smoke import run_all_checks
from agent.watchdog import WATCHDOG_EXIT_CODE, ThermalVRAMWatchdog, WatchdogConfig
from model import FineGrainedMoEModel, MoEConfig, save_deterministic_safetensors


def run_worker_daemon(args: argparse.Namespace) -> int:
    scratch_dir = pathlib.Path(args.scratch_dir)
    scratch_dir.mkdir(parents=True, exist_ok=True)

    cfg = MoEConfig.tiny_ci()
    model = FineGrainedMoEModel(cfg)
    model_lock = threading.Lock()

    def emergency_checkpoint(reason: str) -> str:
        ckpt_path = scratch_dir / "emergency_watchdog_ckpt.safetensors"
        with model_lock:
            snap = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
        digest = save_deterministic_safetensors(
            snap,
            ckpt_path,
            metadata={"reason": reason, "worker_uid": str(os.getuid())},
        )
        print(
            f"[watchdog] saved atomic emergency checkpoint to {ckpt_path} (sha256={digest[:16]}... reason={reason})",
            flush=True,
        )
        return str(ckpt_path)

    wd_cfg = WatchdogConfig(
        poll_interval_sec=args.watchdog_interval,
        max_gpu_temp_c=args.max_gpu_temp_c,
        max_vram_mb=args.max_vram_mb,
        max_ram_mb=args.max_ram_mb,
        checkpoint_dir=str(scratch_dir),
    )
    watchdog = ThermalVRAMWatchdog(wd_cfg, on_checkpoint=emergency_checkpoint)
    watchdog.start()

    stop_requested = False

    def _handle_sig(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    print(
        f"dmoe-worker started (uid={os.getuid()} scratch={scratch_dir} max_temp={args.max_gpu_temp_c}C)",
        flush=True,
    )

    try:
        deadline = time.monotonic() + args.run_seconds if args.run_seconds > 0 else float("inf")
        while not stop_requested and not watchdog.shutdown_event.is_set() and time.monotonic() < deadline:
            time.sleep(0.1)
    finally:
        watchdog.stop()

    if watchdog.trigger is not None:
        print(f"dmoe-worker exiting cleanly via watchdog ({watchdog.trigger.reason})", flush=True)
        return WATCHDOG_EXIT_CODE
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="dmoe hardened rootless worker entrypoint")
    parser.add_argument(
        "--mode",
        choices=["daemon", "security-smoke"],
        default=os.environ.get("DMOE_WORKER_MODE", "daemon"),
    )
    parser.add_argument("--scratch-dir", default=os.environ.get("DMOE_SCRATCH_DIR", "/tmp/dmoe-scratch"))
    parser.add_argument("--watchdog-interval", type=float, default=1.0)
    parser.add_argument("--max-gpu-temp-c", type=float, default=float(os.environ.get("DMOE_MAX_GPU_TEMP_C", "83.0")))
    parser.add_argument("--max-vram-mb", type=float, default=None)
    parser.add_argument("--max-ram-mb", type=float, default=None)
    parser.add_argument("--run-seconds", type=float, default=0.0)
    args = parser.parse_args()

    if args.mode == "security-smoke":
        report = run_all_checks()
        import json

        print(json.dumps(report, indent=2, sort_keys=True), flush=True)
        sys.exit(0 if report["all_passed"] else 1)

    sys.exit(run_worker_daemon(args))


if __name__ == "__main__":
    main()
