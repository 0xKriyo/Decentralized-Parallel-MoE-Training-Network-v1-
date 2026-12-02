"""Phase 7 acceptance tests:
1. Thermal, VRAM, and cgroup RAM watchdog triggers atomic safetensors checkpoint + graceful exit.
2. Dockerfile.rootless & docker-compose.sandbox.yml enforce all rootless container hardening invariants.
3. Live Linux rootless namespace security smoke test (`bwrap --ro-bind / / --tmpfs /tmp --unshare-all --cap-drop ALL`)
   verifies inside the isolated sandbox that:
   - writes to rootfs fail (EROFS / EACCES)
   - privilege escalation fails (UID != 0, NoNewPrivs=1, CapEff=0, setuid(0) denied)
   - memory allocation past ceiling is contained cleanly (child killed/OOM, parent intact)
   - unauthorized outbound & raw sockets are blocked
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys

import pytest
import torch

from agent import (
    ResourceSample,
    ThermalVRAMWatchdog,
    WatchdogConfig,
)
from model import FineGrainedMoEModel, MoEConfig, load_deterministic_safetensors, save_deterministic_safetensors

WORKER_DIR = pathlib.Path(__file__).resolve().parents[1]


def test_phase7_thermal_watchdog_graceful_checkpoint_and_exit(tmp_path: pathlib.Path) -> None:
    torch.manual_seed(7)
    model = FineGrainedMoEModel(MoEConfig.tiny_ci())
    ckpt_file = tmp_path / "thermal_emergency.safetensors"

    def save_cb(reason: str) -> str:
        save_deterministic_safetensors(model.state_dict(), ckpt_file, metadata={"reason": reason})
        return str(ckpt_file)

    samples = [
        ResourceSample(gpu_temp_c=72.0, vram_used_mb=2048.0, vram_limit_mb=6144.0),
        ResourceSample(gpu_temp_c=85.5, vram_used_mb=2048.0, vram_limit_mb=6144.0),
    ]
    idx = {"i": 0}

    def probe(_cfg: WatchdogConfig) -> ResourceSample:
        s = samples[min(idx["i"], len(samples) - 1)]
        idx["i"] += 1
        return s

    wd = ThermalVRAMWatchdog(
        WatchdogConfig(poll_interval_sec=0.02, max_gpu_temp_c=83.0, checkpoint_dir=str(tmp_path)),
        on_checkpoint=save_cb,
        probe=probe,
    )
    wd.start()
    try:
        assert wd.shutdown_event.wait(timeout=2.0), "watchdog did not trigger on thermal overheat"
    finally:
        wd.stop()

    assert wd.trigger is not None
    assert wd.trigger.reason.startswith("thermal_limit_exceeded:85.5C")
    assert ckpt_file.exists()
    reloaded = load_deterministic_safetensors(ckpt_file)
    assert set(reloaded.keys()) == set(model.state_dict().keys())


def test_phase7_vram_and_cgroup_ram_watchdog_triggers(tmp_path: pathlib.Path) -> None:
    saved_reasons: list[str] = []

    # 1. GPU VRAM soft-ceiling trigger (92% >= 90%)
    wd_vram = ThermalVRAMWatchdog(
        WatchdogConfig(poll_interval_sec=0.02, max_vram_ratio=0.90),
        on_checkpoint=lambda r: (saved_reasons.append(r), str(tmp_path / "vram.safetensors"))[1],
        probe=lambda _c: ResourceSample(gpu_temp_c=65.0, vram_used_mb=5650.0, vram_limit_mb=6144.0),
    )
    wd_vram.start()
    try:
        assert wd_vram.shutdown_event.wait(timeout=2.0)
    finally:
        wd_vram.stop()
    assert wd_vram.trigger is not None and wd_vram.trigger.reason.startswith("vram_limit_exceeded:")

    # 2. Cgroup host RAM ceiling trigger (93% >= 90%)
    wd_ram = ThermalVRAMWatchdog(
        WatchdogConfig(poll_interval_sec=0.02, max_cgroup_mem_ratio=0.90),
        on_checkpoint=lambda r: (saved_reasons.append(r), str(tmp_path / "ram.safetensors"))[1],
        probe=lambda _c: ResourceSample(cgroup_mem_mb=950.0, cgroup_limit_mb=1024.0),
    )
    wd_ram.start()
    try:
        assert wd_ram.shutdown_event.wait(timeout=2.0)
    finally:
        wd_ram.stop()
    assert wd_ram.trigger is not None and wd_ram.trigger.reason.startswith("cgroup_ram_limit_exceeded:")
    assert len(saved_reasons) == 2


def test_phase7_dockerfile_and_compose_hardening_spec() -> None:
    dockerfile = (WORKER_DIR / "Dockerfile.rootless").read_text(encoding="utf-8")
    assert "USER 10001:10001" in dockerfile
    assert "chmod a-s" in dockerfile
    assert "chmod -R a-w /app" in dockerfile
    assert 'ENTRYPOINT ["python", "-m", "agent.entrypoint"]' in dockerfile

    compose = (WORKER_DIR / "docker-compose.sandbox.yml").read_text(encoding="utf-8")
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "- ALL" in compose
    assert "noexec,nosuid,nodev" in compose
    assert "internal: true" in compose
    assert "pids_limit: 128" in compose


def test_phase7_linux_rootless_namespace_security_smoke() -> None:
    """Execute `agent.entrypoint --mode security-smoke` inside an actual rootless Linux
    namespace sandbox (`bwrap --ro-bind / / --tmpfs /tmp --unshare-all --cap-drop ALL`).
    """
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        pytest.skip("bwrap not installed")

    # Mount entire host rootfs read-only, bind /app read-only, give clean ephemeral /tmp,
    # unshare user+mount+pid+ipc+uts+net namespaces, and drop ALL Linux capabilities!
    cmd = [
        bwrap,
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--unshare-all",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--setenv",
        "PYTHONPATH",
        f"{WORKER_DIR / 'src'}:{WORKER_DIR / 'src' / 'proto'}",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "TMPDIR",
        "/tmp",
        sys.executable,
        "-m",
        "agent.entrypoint",
        "--mode",
        "security-smoke",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    assert proc.returncode == 0, (
        f"rootless namespace security smoke failed (rc={proc.returncode}):\n"
        f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )

    report = json.loads(proc.stdout)
    print(json.dumps(report, indent=2, sort_keys=True))
    assert report["all_passed"] is True
    assert report["checks"]["readonly_rootfs"]["passed"] is True
    assert report["checks"]["privilege_escalation"]["passed"] is True
    assert report["checks"]["memory_ceiling"]["passed"] is True
    assert report["checks"]["network_isolation"]["passed"] is True
