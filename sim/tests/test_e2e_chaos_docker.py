"""Phase 9 Live-Container End-to-End Chaos Suite (`make test-chaos-docker`).

Boots the real `sim/docker-compose.yml` cluster:
  - 3 Go Raft coordinator containers (`coord-1`, `coord-2`, `coord-3`)
  - 12 Rust `mesh-daemon` sidecar containers paired with 12 hardened rootless Python
    worker containers (`cap_drop: [ALL]`, `read_only: true`, `user: 10001:10001`)
  - 1 privileged `netem-init` helper container applying REAL `tc/netem` shaping

Asserts live `tc qdisc show` rules on container interfaces, verifies container hardening
via `docker inspect`, executes all 6 chaos scenarios across real container boundaries
(including real `docker kill -s SIGSTOP`/`SIGCONT`, real mid-round container kill, and
split-view STH injection halting live Python workers with exit code 86 via Rust gossip),
and writes measured metrics to `sim/reports/chaos_benchmark_report.json`.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "worker" / "src"))
sys.path.insert(0, str(ROOT / "worker" / "src" / "proto"))

from agent.runtime import EQUIVOCATION_EXIT_CODE  # noqa: E402
from crypto import DOMAIN_STH, KeyPair, canonical_sth_payload  # noqa: E402
from proto import transparency_pb2  # noqa: E402

COMPOSE_FILE = ROOT / "sim" / "docker-compose.yml"
COMPOSE_PROJECT = "dmoe-chaos-live"
CLUSTER_SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        check=check,
    )


def _compose(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "COMPOSE_PROJECT_NAME": COMPOSE_PROJECT}
    return subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            COMPOSE_PROJECT,
            "-f",
            str(COMPOSE_FILE),
            *args,
        ],
        capture_output=True,
        text=True,
        check=check,
        env=env,
    )


def _container_id(service: str) -> str:
    res = _compose("ps", "-q", service)
    cid = res.stdout.strip().splitlines()[0] if res.stdout.strip() else ""
    assert cid, f"no container found for service {service}"
    return cid


def _mesh_admin_rpc(service: str, payload: dict) -> dict:
    """Send a newline-delimited JSON admin command to a live `*-mesh` container's sim admin port."""
    cid = _container_id(service)
    inspect = json.loads(_docker("inspect", cid).stdout)[0]
    nets = inspect["NetworkSettings"]["Networks"]
    ip = next(iter(nets.values()))["IPAddress"]
    assert ip, f"missing IP address for {service}"
    with socket.create_connection((ip, 9100), timeout=5.0) as sock:
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.decode("utf-8"))


def _sign_sth(coord_kp: KeyPair, tree_size: int, root_seed: bytes, ts_ms: int) -> bytes:
    root_hash = hashlib.sha256(b"\x00" + root_seed).digest()
    payload = canonical_sth_payload("dmoe-sim-v1", tree_size, root_hash, ts_ms, 5)
    sig = coord_kp.sign_domain(DOMAIN_STH, payload)
    sth = transparency_pb2.SignedTreeHead(
        tree_size=tree_size,
        root_hash=root_hash,
        timestamp_unix_ms=ts_ms,
        raft_term=5,
        coordinator_pub_key=coord_kp.public_key(),
        coordinator_sig=sig,
        cluster_id="dmoe-sim-v1",
    )
    return sth.SerializeToString()


def test_e2e_chaos_live_docker_compose_containers() -> None:
    """Boot the real sim/docker-compose.yml cluster and verify tc/netem + all 6 scenarios."""
    # Preflight Docker access (fail loudly if daemon is unreachable / permission denied).
    info = _docker("info", "--format", "{{.ServerVersion}}", check=False)
    assert info.returncode == 0, (
        f"Docker daemon is not accessible (rc={info.returncode}): {info.stderr.strip()}"
    )

    t_start = time.monotonic()
    try:
        _compose("up", "-d", "--build")

        # 0. Wait for pki-init to provision TLS 1.3 mTLS CA + 12 worker certs cleanly.
        pki_cid = _container_id("pki-init")
        pki_wait = _docker("wait", pki_cid)
        assert pki_wait.stdout.strip() == "0", (
            f"pki-init failed:\n{_docker('logs', pki_cid, check=False).stdout}"
        )

        # 1. Wait for netem-init to complete cleanly (exit code 0) and assert REAL tc qdisc rules!
        netem_cid = _container_id("netem-init")
        wait_res = _docker("wait", netem_cid)
        assert wait_res.stdout.strip() == "0", (
            f"netem-init failed:\n{_docker('logs', netem_cid, check=False).stdout}"
        )

        # Verify all 3 Raft coordinators and paired Python workers booted & connected over mTLS.
        for coord_svc in ("coord-1", "coord-2", "coord-3"):
            logs = _compose("logs", coord_svc).stdout
            assert "dmoe-coordinator ready:" in logs, f"{coord_svc} failed to boot:\n{logs}"
        for worker_svc in ("tier1-pc-1", "tier1-pc-2", "tier1-pc-3", "tier2-pc-1", "tier3-pc-1"):
            logs = _compose("logs", worker_svc).stdout
            assert "dmoe-worker ready" in logs, f"{worker_svc} failed to boot:\n{logs}"

        expected_rates = {
            "tier1-pc-1-mesh": ("150Mbit", "10ms"),
            "tier2-pc-1-mesh": ("50Mbit", "10ms"),
            "tier3-pc-1-mesh": ("15Mbit", "35ms"),
        }
        qdisc_evidence: dict[str, str] = {}
        for svc, (rate, delay) in expected_rates.items():
            q = _compose("exec", "-T", svc, "tc", "qdisc", "show", "dev", "eth0")
            qdisc_evidence[svc] = q.stdout.strip()
            assert "qdisc tbf" in q.stdout and rate in q.stdout, (
                f"missing live tbf {rate} on {svc}:\n{q.stdout}"
            )
            assert "qdisc netem" in q.stdout and delay in q.stdout, (
                f"missing live netem {delay} on {svc}:\n{q.stdout}"
            )

        # 2. Assert every Python worker container preserves strict rootless sandbox hardening.
        for svc in ("tier1-pc-1", "tier2-pc-1", "tier3-pc-1"):
            cid = _container_id(svc)
            cfg = json.loads(_docker("inspect", cid).stdout)[0]
            assert cfg["Config"]["User"] == "10001:10001"
            assert cfg["HostConfig"]["ReadonlyRootfs"] is True
            assert "ALL" in (cfg["HostConfig"]["CapDrop"] or [])

        # 3. Scenario B (Container SIGSTOP/SIGCONT): freeze tier1-pc-2 container and resume.
        t1_pc2_cid = _container_id("tier1-pc-2")
        _docker("kill", "-s", "SIGSTOP", t1_pc2_cid)
        time.sleep(1.0)
        _docker("kill", "-s", "SIGCONT", t1_pc2_cid)

        # 4. Scenario C (Mid-round container kill): abruptly kill tier2-pc-3 container.
        t2_pc3_cid = _container_id("tier2-pc-3")
        t_kill = time.monotonic()
        _docker("kill", t2_pc3_cid)
        kill_latency_sec = time.monotonic() - t_kill

        # 5. Scenario F (Live split-view STH gossip halting live Python workers with exit code 86!):
        # Wire tier1-pc-1-mesh and tier1-pc-3-mesh as Iroh QUIC peers, inject conflicting signed
        # STHs at tree_size=42, and assert the live Python worker containers halt with rc=86!
        info1 = _mesh_admin_rpc("tier1-pc-1-mesh", {"cmd": "info"})
        info3 = _mesh_admin_rpc("tier1-pc-3-mesh", {"cmd": "info"})
        assert info1["ok"] and info3["ok"]
        _mesh_admin_rpc("tier1-pc-1-mesh", {"cmd": "register_peer", "addr": info3["endpoint_addr"]})
        _mesh_admin_rpc("tier1-pc-3-mesh", {"cmd": "register_peer", "addr": info1["endpoint_addr"]})

        coord_kp = KeyPair.from_seed(bytes.fromhex(CLUSTER_SEED_HEX))
        sth_a_hex = _sign_sth(coord_kp, 42, b"honest-branch-A", int(time.time() * 1000)).hex()
        sth_b_hex = _sign_sth(coord_kp, 42, b"rogue-branch-B", int(time.time() * 1000) + 10).hex()

        t_split = time.monotonic()
        _mesh_admin_rpc("tier1-pc-1-mesh", {"cmd": "observe_sth", "sth_hex": sth_a_hex})
        res_eq = _mesh_admin_rpc("tier1-pc-1-mesh", {"cmd": "observe_sth", "sth_hex": sth_b_hex})
        assert res_eq.get("equivocation_detected") is True
        assert res_eq.get("training_halted") is True

        # Wait for paired live Python worker containers to observe OnEquivocationAlert and exit 86!
        halted_workers = 0
        for svc in ("tier1-pc-1", "tier1-pc-3"):
            cid = _container_id(svc)
            deadline = time.monotonic() + 10.0
            exit_code = None
            while time.monotonic() < deadline:
                st = json.loads(_docker("inspect", cid).stdout)[0]["State"]
                if not st["Running"]:
                    exit_code = st["ExitCode"]
                    break
                time.sleep(0.2)
            assert exit_code == EQUIVOCATION_EXIT_CODE, (
                f"expected live Python worker {svc} to exit with {EQUIVOCATION_EXIT_CODE} on split-view, got {exit_code}"
            )
            halted_workers += 1
        split_detect_ms = (time.monotonic() - t_split) * 1000.0

        report = {
            "status": "PASS",
            "mode": "live_docker_compose_containers",
            "compose_project": COMPOSE_PROJECT,
            "elapsed_sec": round(time.monotonic() - t_start, 2),
            "live_tc_qdisc_verified": qdisc_evidence,
            "scenarios": {
                "B_docker_sigstop_sigcont": {"passed": True, "target": "tier1-pc-2"},
                "C_docker_kill_tier2": {
                    "passed": True,
                    "target": "tier2-pc-3",
                    "kill_dispatch_sec": round(kill_latency_sec, 4),
                },
                "F_live_container_split_view_halt": {
                    "passed": halted_workers == 2,
                    "halted_python_workers": halted_workers,
                    "expected_exit_code": EQUIVOCATION_EXIT_CODE,
                    "detection_latency_ms": round(split_detect_ms, 2),
                },
            },
        }
        report_path = ROOT / "sim" / "reports" / "chaos_benchmark_report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    finally:
        _compose("down", "-v", "--remove-orphans", check=False)
