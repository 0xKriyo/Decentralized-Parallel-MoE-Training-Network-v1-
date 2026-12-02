"""Worker daemon entrypoint, thermal/VRAM watchdog, and container security smoke verifier."""

from .security_smoke import (
    check_memory_ceiling_containment,
    check_outbound_network_isolation,
    check_privilege_escalation,
    check_readonly_rootfs,
    run_all_checks,
)
from .watchdog import (
    WATCHDOG_EXIT_CODE,
    ResourceSample,
    ThermalVRAMWatchdog,
    WatchdogConfig,
    WatchdogTrigger,
)

__all__ = [
    "WATCHDOG_EXIT_CODE",
    "ResourceSample",
    "ThermalVRAMWatchdog",
    "WatchdogConfig",
    "WatchdogTrigger",
    "check_memory_ceiling_containment",
    "check_outbound_network_isolation",
    "check_privilege_escalation",
    "check_readonly_rootfs",
    "run_all_checks",
]
