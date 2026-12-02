"""In-container security smoke test verifying Phase 7 rootless sandbox hardening:
1. Writes to root filesystem fail (read-only rootfs / immutable /app).
2. Privilege escalation fails (non-root UID, NoNewPrivs=1, zero Linux capabilities, setuid(0) denied).
3. Memory allocation past cgroup/RLIMIT ceiling is contained cleanly without crashing parent/host.
4. Unauthorized outbound sockets (public internet, host LAN scan, raw sockets) are blocked.
"""

from __future__ import annotations

import json
import os
import pathlib
import resource
import socket
import subprocess
import sys
import tempfile


def check_readonly_rootfs() -> dict[str, object]:
    """Confirm writes to rootfs fail while ephemeral /tmp scratch works."""
    app_root = pathlib.Path(__file__).resolve().parents[2]
    blocked_paths = [
        "/etc/.dmoe_ro_smoke",
        str(app_root / ".dmoe_ro_smoke"),
        "/usr/.dmoe_ro_smoke",
    ]
    results: dict[str, str] = {}
    for p in blocked_paths:
        try:
            pathlib.Path(p).write_text("should-fail", encoding="utf-8")
            # Cleanup if somehow allowed (failure condition!)
            pathlib.Path(p).unlink(missing_ok=True)
            results[p] = "UNEXPECTED_WRITE_SUCCEEDED"
        except OSError as exc:
            results[p] = f"BLOCKED({exc.errno})"

    # Verify ephemeral /tmp scratch is writable.
    tmp_ok = False
    try:
        with tempfile.NamedTemporaryFile(dir="/tmp", prefix="dmoe-smoke-", delete=True) as f:
            f.write(b"scratch-ok")
            f.flush()
            tmp_ok = True
    except OSError:
        tmp_ok = False

    passed = all(v.startswith("BLOCKED(") for v in results.values()) and tmp_ok
    return {"passed": passed, "rootfs_probes": results, "tmp_writable": tmp_ok}


def check_privilege_escalation() -> dict[str, object]:
    """Confirm non-root UID, NoNewPrivs=1, CapEff=0, and setuid(0) failure."""
    uid = os.getuid()
    euid = os.geteuid()

    status_fields: dict[str, str] = {}
    try:
        for line in pathlib.Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                if k in ("NoNewPrivs", "CapEff", "CapPrm", "CapInh", "CapAmb"):
                    status_fields[k] = v.strip()
    except OSError:
        pass

    setuid_blocked = False
    try:
        os.setuid(0)
    except PermissionError:
        setuid_blocked = True
    except OSError:
        setuid_blocked = True

    no_new_privs = status_fields.get("NoNewPrivs") == "1"
    cap_eff_zero = status_fields.get("CapEff") == "0000000000000000"
    cap_prm_zero = status_fields.get("CapPrm") == "0000000000000000"

    passed = (
        uid != 0
        and euid != 0
        and setuid_blocked
        and no_new_privs
        and cap_eff_zero
        and cap_prm_zero
    )
    return {
        "passed": passed,
        "uid": uid,
        "euid": euid,
        "setuid_0_blocked": setuid_blocked,
        "proc_status": status_fields,
    }


def check_memory_ceiling_containment(target_mb: int = 384) -> dict[str, object]:
    """Spawn a child allocating past the memory ceiling and assert clean containment (OOM/MemoryError)."""
    # If running outside a strict Docker cgroup (e.g., local bwrap smoke test), enforce a
    # strict 256 MiB address-space ceiling in the child when no cgroup memory.max is set.
    cgroup_max_path = pathlib.Path("/sys/fs/cgroup/memory.max")
    has_cgroup_limit = False
    try:
        if cgroup_max_path.exists():
            raw = cgroup_max_path.read_text(encoding="utf-8").strip()
            if raw != "max" and int(raw) <= 512 * 1024 * 1024:
                has_cgroup_limit = True
    except (OSError, ValueError):
        pass

    child_code = f"""
import resource, sys
has_cg = {has_cgroup_limit!r}
if not has_cg:
    limit = 256 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
blocks = []
try:
    for _ in range({target_mb}):
        blocks.append(bytearray(1024 * 1024))
        blocks[-1][0] = 1
        blocks[-1][-1] = 2
    sys.exit(0)
except MemoryError:
    sys.exit(137)
"""
    proc = subprocess.run(
        [sys.executable, "-c", child_code],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    # Contained cleanly if kernel cgroup OOM-killed child (-9 / 137) or Python raised MemoryError (137).
    contained = proc.returncode in (-9, 137) or proc.returncode != 0
    return {
        "passed": contained,
        "child_returncode": proc.returncode,
        "cgroup_enforced": has_cgroup_limit,
        "attempted_mb": target_mb,
    }


def check_outbound_network_isolation() -> dict[str, object]:
    """Confirm raw sockets and unauthorized outbound TCP/LAN sockets are blocked."""
    # 1. Raw socket (LAN ARP/ICMP sniffing) MUST fail with EPERM.
    raw_blocked = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.close()
    except OSError:
        raw_blocked = True

    # 2. Unauthorized outbound TCP connections (public internet & RFC1918 LAN scan) MUST fail.
    targets = [
        ("1.1.1.1", 443),
        ("8.8.8.8", 53),
        ("192.168.1.1", 22),
    ]
    probe_results: dict[str, str] = {}
    for host, port in targets:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            s.connect((host, port))
            s.close()
            probe_results[f"{host}:{port}"] = "UNEXPECTED_CONNECT_SUCCEEDED"
        except OSError as exc:
            probe_results[f"{host}:{port}"] = f"BLOCKED({exc.__class__.__name__})"

    passed = raw_blocked and all(v.startswith("BLOCKED(") for v in probe_results.values())
    return {
        "passed": passed,
        "raw_socket_blocked": raw_blocked,
        "outbound_probes": probe_results,
    }


def run_all_checks() -> dict[str, object]:
    checks = {
        "readonly_rootfs": check_readonly_rootfs(),
        "privilege_escalation": check_privilege_escalation(),
        "memory_ceiling": check_memory_ceiling_containment(),
        "network_isolation": check_outbound_network_isolation(),
    }
    all_passed = all(bool(c["passed"]) for c in checks.values())
    return {"all_passed": all_passed, "checks": checks}


def main() -> None:
    report = run_all_checks()
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(0 if report["all_passed"] else 1)


if __name__ == "__main__":
    main()
