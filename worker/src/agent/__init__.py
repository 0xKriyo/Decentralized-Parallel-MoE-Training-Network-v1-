"""Worker daemon entrypoint, mTLS/UDS clients, runtime loop, watchdog, and security smoke verifier."""

from .clients import (
    CoordinatorGRPCClient,
    MeshDaemonUDSClient,
    verify_equivocation_proof_python,
    verify_vrf_assignment_python,
)
from .runtime import (
    EQUIVOCATION_EXIT_CODE,
    StandaloneWorkerDaemon,
    WorkerDaemonConfig,
)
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
    "CoordinatorGRPCClient",
    "EQUIVOCATION_EXIT_CODE",
    "MeshDaemonUDSClient",
    "ResourceSample",
    "StandaloneWorkerDaemon",
    "ThermalVRAMWatchdog",
    "WATCHDOG_EXIT_CODE",
    "WatchdogConfig",
    "WatchdogTrigger",
    "WorkerDaemonConfig",
    "check_memory_ceiling_containment",
    "check_outbound_network_isolation",
    "check_privilege_escalation",
    "check_readonly_rootfs",
    "run_all_checks",
    "verify_equivocation_proof_python",
    "verify_vrf_assignment_python",
]
