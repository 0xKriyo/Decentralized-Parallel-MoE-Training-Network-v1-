"""Local thermal, GPU VRAM, and cgroup host-RAM watchdog for the worker sandbox.

Monitors hardware/cgroup health continuously and triggers an atomic emergency
safetensors checkpoint + graceful exit BEFORE host OOM kills or thermal shutdowns.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable

import torch

WATCHDOG_EXIT_CODE = 75  # EX_TEMPFAIL: graceful checkpointed watchdog exit


@dataclass(frozen=True)
class ResourceSample:
    gpu_temp_c: float | None = None
    vram_used_mb: float | None = None
    vram_limit_mb: float | None = None
    cgroup_mem_mb: float | None = None
    cgroup_limit_mb: float | None = None


@dataclass(frozen=True)
class WatchdogConfig:
    poll_interval_sec: float = 1.0
    max_gpu_temp_c: float = 83.0
    max_vram_ratio: float = 0.90
    max_vram_mb: float | None = None
    max_cgroup_mem_ratio: float = 0.90
    max_ram_mb: float | None = None
    checkpoint_dir: str = "/tmp/dmoe-scratch"


@dataclass
class WatchdogTrigger:
    reason: str
    sample: ResourceSample
    checkpoint_path: str | None = None
    triggered_at_unix_ms: int = 0


def read_cgroup_memory_mb() -> tuple[float | None, float | None]:
    """Read Linux cgroup v2 (or v1 fallback) current memory and ceiling in MiB."""
    v2_cur = pathlib.Path("/sys/fs/cgroup/memory.current")
    v2_max = pathlib.Path("/sys/fs/cgroup/memory.max")
    try:
        if v2_cur.exists() and v2_max.exists():
            cur_bytes = int(v2_cur.read_text(encoding="utf-8").strip())
            max_raw = v2_max.read_text(encoding="utf-8").strip()
            limit_mb = None if max_raw == "max" else int(max_raw) / (1024.0 * 1024.0)
            return cur_bytes / (1024.0 * 1024.0), limit_mb
    except (OSError, ValueError):
        pass

    # Fallback: process RSS from /proc/self/statm
    try:
        statm = pathlib.Path("/proc/self/statm").read_text(encoding="utf-8").split()
        rss_pages = int(statm[1])
        page_size = os.sysconf("SC_PAGE_SIZE")
        return (rss_pages * page_size) / (1024.0 * 1024.0), None
    except (OSError, ValueError, IndexError):
        return None, None


def read_gpu_thermal_and_vram() -> tuple[float | None, float | None, float | None]:
    """Read (gpu_temp_c, vram_used_mb, vram_total_mb) via PyTorch CUDA or nvidia-smi."""
    temp_c: float | None = None
    used_mb: float | None = None
    total_mb: float | None = None

    if torch.cuda.is_available():
        try:
            free_b, total_b = torch.cuda.mem_get_info()
            used_mb = (total_b - free_b) / (1024.0 * 1024.0)
            total_mb = total_b / (1024.0 * 1024.0)
        except Exception:
            pass

    try:
        proc = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=temperature.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            first_line = proc.stdout.strip().splitlines()[0]
            parts = [p.strip() for p in first_line.split(",")]
            if len(parts) >= 3:
                temp_c = float(parts[0])
                if used_mb is None:
                    used_mb = float(parts[1])
                if total_mb is None:
                    total_mb = float(parts[2])
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    return temp_c, used_mb, total_mb


def default_resource_probe(cfg: WatchdogConfig) -> ResourceSample:
    temp_c, vram_used, vram_total = read_gpu_thermal_and_vram()
    mem_used, mem_limit = read_cgroup_memory_mb()
    vram_lim = cfg.max_vram_mb if cfg.max_vram_mb is not None else vram_total
    ram_lim = cfg.max_ram_mb if cfg.max_ram_mb is not None else mem_limit
    return ResourceSample(
        gpu_temp_c=temp_c,
        vram_used_mb=vram_used,
        vram_limit_mb=vram_lim,
        cgroup_mem_mb=mem_used,
        cgroup_limit_mb=ram_lim,
    )


class ThermalVRAMWatchdog:
    """Background watchdog thread that triggers graceful checkpointing before OOM/overheat."""

    def __init__(
        self,
        cfg: WatchdogConfig,
        on_checkpoint: Callable[[str], str | None],
        probe: Callable[[WatchdogConfig], ResourceSample] | None = None,
    ) -> None:
        self.cfg = cfg
        self._on_checkpoint = on_checkpoint
        self._probe = probe or default_resource_probe
        self.shutdown_event = threading.Event()
        self._stop_thread = threading.Event()
        self._thread: threading.Thread | None = None
        self.trigger: WatchdogTrigger | None = None

    def evaluate_sample(self, sample: ResourceSample) -> str | None:
        """Return a non-None trigger reason if any thermal, VRAM, or RAM threshold is breached."""
        if sample.gpu_temp_c is not None and sample.gpu_temp_c >= self.cfg.max_gpu_temp_c:
            return (
                f"thermal_limit_exceeded:{sample.gpu_temp_c:.1f}C>={self.cfg.max_gpu_temp_c:.1f}C"
            )
        if (
            sample.vram_used_mb is not None
            and sample.vram_limit_mb is not None
            and sample.vram_limit_mb > 0
        ):
            ratio = sample.vram_used_mb / sample.vram_limit_mb
            if ratio >= self.cfg.max_vram_ratio:
                return (
                    f"vram_limit_exceeded:{sample.vram_used_mb:.1f}/{sample.vram_limit_mb:.1f}MB"
                )
        if (
            sample.cgroup_mem_mb is not None
            and sample.cgroup_limit_mb is not None
            and sample.cgroup_limit_mb > 0
        ):
            ratio = sample.cgroup_mem_mb / sample.cgroup_limit_mb
            if ratio >= self.cfg.max_cgroup_mem_ratio:
                return (
                    f"cgroup_ram_limit_exceeded:{sample.cgroup_mem_mb:.1f}/{sample.cgroup_limit_mb:.1f}MB"
                )
        return None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_thread.clear()
        self._thread = threading.Thread(target=self._run_loop, name="dmoe-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_thread.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _run_loop(self) -> None:
        while not self._stop_thread.is_set():
            sample = self._probe(self.cfg)
            reason = self.evaluate_sample(sample)
            if reason is not None:
                ckpt_path = self._on_checkpoint(reason)
                self.trigger = WatchdogTrigger(
                    reason=reason,
                    sample=sample,
                    checkpoint_path=ckpt_path,
                    triggered_at_unix_ms=int(time.time() * 1000),
                )
                self.shutdown_event.set()
                return
            self._stop_thread.wait(self.cfg.poll_interval_sec)
