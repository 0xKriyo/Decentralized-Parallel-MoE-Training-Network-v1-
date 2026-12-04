"""Phase 9 Live-Container End-to-End Chaos Suite (`make test-chaos-docker`).

Boots the real `sim/docker-compose.yml` cluster:
  - 1 `pki-init` container provisioning TLS 1.3 mTLS CA + Ed25519-bound certs
  - 3 Go Raft coordinator containers (`coord-1`, `coord-2`, `coord-3`)
  - 12 Rust `mesh-daemon` sidecar containers paired with 12 hardened rootless Python
    worker containers (`cap_drop: [ALL]`, `read_only: true`, `user: 10001:10001`)
  - 1 privileged `netem-init` helper container applying REAL `tc/netem` shaping

Executes and cryptographically/statefully verifies ALL 6 chaos scenarios across real
running container boundaries, real Raft FSM + Transparency Log transitions (via mTLS gRPC
+ leader FSM inspector), and real Iroh QUIC gossip/pipeline traffic under live `tc/netem`:
  - Scenario A: >= 3 consecutive heterogeneous DyLU rounds with monotonic val-loss drop,
                non-zero Iroh QUIC wire bytes, and Raft-verified CommitAck manifests
  - Scenario B: Real `docker kill -s SIGSTOP`/`SIGCONT` zombie lease fencing (`token=1` ->
                reclaimed `token=2` -> `REJECT_STALE` logged & excluded from signed manifest)
  - Scenario C: Real mid-round `docker kill tier2-pc-3` on an active 4-stage Tier 2 pipeline
                -> corroborated neighbor `FaultReport`s -> `-0.25` score drop -> surviving
                Tier 2 containers execute > 0 real Tier 3 spillover tasks before round barrier
  - Scenario D: 4 Tier 2 peers sharing `AS64999` admitted via live mTLS gRPC -> 0 Tier 2
                pipelines formed from that ASN bucket, clean Tier 3 fallback
  - Scenario E: Loud poisoned delta gossiped over live Iroh QUIC clipped by live Multi-Krum
                + stealth tampered segment bisected by live replay auditor container (`tier1-pc-1`)
                -> signed `ReplayAuditVerdict` -> RFC 6962 Transparency Log eviction + next-round VRF ban
  - Scenario F: Live conflicting STHs injected over Iroh QUIC -> `tier1-pc-1` & `tier1-pc-3`
                save emergency checkpoints and exit with code 86

Writes real measured metrics to `sim/reports/chaos_docker_report.json` (preserving
`sim/reports/chaos_benchmark_report.json`).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

import torch

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "worker" / "src"))
sys.path.insert(0, str(ROOT / "worker" / "src" / "proto"))

from agent.clients import (  # noqa: E402
    CoordinatorGRPCClient,
    _shuffle_by_vrf,
    compute_roster_merkle_root,
    derive_round_seed,
)
from agent.runtime import EQUIVOCATION_EXIT_CODE, _deterministic_batch_loader  # noqa: E402
from crypto import DOMAIN_STH, KeyPair, canonical_sth_payload  # noqa: E402
from model import FineGrainedMoEModel, MoEConfig  # noqa: E402
from proto import control_pb2, dataplane_pb2, transparency_pb2  # noqa: E402
from training.sparseloco import SparseLoCoCompressor, sign_envelope  # noqa: E402
from verification.replay import record_worker_segment  # noqa: E402

COMPOSE_FILE = ROOT / "sim" / "docker-compose.yml"
COMPOSE_PROJECT = "dmoe-chaos-live"
CLUSTER_SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
MOCK_DRAND_SEED_HEX = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"

TIER1_SERVICES = ("tier1-pc-1", "tier1-pc-2", "tier1-pc-3")
TIER2_SERVICES = ("tier2-pc-1", "tier2-pc-2", "tier2-pc-3", "tier2-pc-4", "tier2-pc-5")
TIER3_SERVICES = ("tier3-pc-1", "tier3-pc-2", "tier3-pc-3", "tier3-pc-4")
ALL_WORKERS = TIER1_SERVICES + TIER2_SERVICES + TIER3_SERVICES
COORD_SERVICES = (("coord-1", 8001, 8101), ("coord-2", 8002, 8102), ("coord-3", 8003, 8103))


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
    res = _compose("ps", "-a", "-q", service)
    cid = res.stdout.strip().splitlines()[0] if res.stdout.strip() else ""
    assert cid, f"no container found for service {service}"
    return cid


def _container_ip(service: str) -> str:
    cid = _container_id(service)
    inspect = json.loads(_docker("inspect", cid).stdout)[0]
    nets = inspect["NetworkSettings"]["Networks"]
    ip = next(iter(nets.values()))["IPAddress"]
    assert ip, f"missing IP address for {service}"
    return ip


def _wait_log(svc: str, needle: str, timeout: float = 60.0) -> str:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        res = _compose("logs", svc, check=False)
        last = (res.stdout or "") + (res.stderr or "")
        if needle in last:
            return last
        time.sleep(0.5)
    return last


def _parse_worker_events(svc: str) -> list[dict]:
    res = _compose("logs", svc, check=False)
    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    events: list[dict] = []
    for line in combined.splitlines():
        idx = line.find("DMOE_EVENT ")
        if idx >= 0:
            raw_json = line[idx + len("DMOE_EVENT ") :].strip()
            try:
                events.append(json.loads(raw_json))
            except json.JSONDecodeError:
                continue
    return events


def _wait_worker_event(
    svc: str,
    event_type: str,
    *,
    round_id: int | None = None,
    challenge_id: str | None = None,
    timeout: float = 30.0,
) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for ev in _parse_worker_events(svc):
            if ev.get("type") != event_type:
                continue
            if round_id is not None and int(ev.get("round_id", -1)) != round_id:
                continue
            if challenge_id is not None and ev.get("challenge_id") != challenge_id:
                continue
            return ev
        time.sleep(0.25)
    logs = _compose("logs", "--tail", "60", svc, check=False)
    raise AssertionError(
        f"timed out waiting for {svc} event type={event_type} round_id={round_id} challenge_id={challenge_id}\n"
        f"recent logs:\n{logs.stdout}\n{logs.stderr}"
    )


def _mesh_admin_rpc(service: str, payload: dict) -> dict:
    """Send a newline-delimited JSON admin command to a live `*-mesh` container's sim admin port."""
    ip = _container_ip(service)
    with socket.create_connection((ip, 9100), timeout=5.0) as sock:
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = sock.recv(8192)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.decode("utf-8"))


def _extract_pki_from_cluster(dest_dir: pathlib.Path) -> dict[str, str]:
    """Read ca.pem, manifest.json, and UID-10001 test client certs from the live cluster-pki volume."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    py_script = (
        "import base64, io, pathlib, tarfile\n"
        "buf = io.BytesIO()\n"
        "root = pathlib.Path('/etc/dmoe-pki')\n"
        "with tarfile.open(fileobj=buf, mode='w') as tf:\n"
        "    for rel in ['ca.pem', 'manifest.json']:\n"
        "        tf.add(root / rel, arcname=rel)\n"
        "    for w in ['admin-client','sybil-pc-1','sybil-pc-2','sybil-pc-3','sybil-pc-4','byz-loud','byz-stealth']:\n"
        "        for fn in ['cert.pem', 'key.pem', 'seed.hex']:\n"
        "            p = root / 'workers' / w / fn\n"
        "            if p.exists():\n"
        "                tf.add(p, arcname=f'workers/{w}/{fn}')\n"
        "print(base64.b64encode(buf.getvalue()).decode('ascii'))\n"
    )
    res = _compose("exec", "-T", "tier1-pc-1", "python", "-c", py_script)
    tar_bytes = base64.b64decode(res.stdout.strip())
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r") as tf:
        tf.extractall(dest_dir, filter="data")
    return json.loads((dest_dir / "manifest.json").read_text(encoding="utf-8"))


class CoordinatorInspector:
    """Combines the real mTLS 1.3 + Ed25519 gRPC client against coord-1..3 with
    leader-routed Raft FSM inspection & round orchestration endpoints."""

    def __init__(self, pki_dir: pathlib.Path) -> None:
        self.pki_dir = pki_dir
        self.ca_pem = (pki_dir / "ca.pem").read_bytes()
        self.coord_ips = {name: _container_ip(name) for name, _, _ in COORD_SERVICES}
        self.grpc_targets = ",".join(
            f"{self.coord_ips[name]}:{gport}" for name, gport, _ in COORD_SERVICES
        )
        self.admin_urls = [
            f"http://{self.coord_ips[name]}:{aport}" for name, _, aport in COORD_SERVICES
        ]
        self.grpc = self.make_grpc_client("admin-client")

    def make_grpc_client(self, worker_name: str) -> CoordinatorGRPCClient:
        wdir = self.pki_dir / "workers" / worker_name
        kp = KeyPair.from_seed(bytes.fromhex((wdir / "seed.hex").read_text(encoding="utf-8").strip()))
        return CoordinatorGRPCClient(
            target=self.grpc_targets,
            keypair=kp,
            ca_cert_pem=self.ca_pem,
            client_cert_pem=(wdir / "cert.pem").read_bytes(),
            client_key_pem=(wdir / "key.pem").read_bytes(),
            server_name="coord-1",
            timeout_sec=10.0,
        )

    def close(self) -> None:
        self.grpc.close()

    def leader_admin_url(self, timeout: float = 20.0) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for url in self.admin_urls:
                try:
                    with urllib.request.urlopen(f"{url}/status", timeout=2.0) as resp:
                        st = json.loads(resp.read().decode("utf-8"))
                        if st.get("is_leader"):
                            return url
                except Exception:
                    continue
            time.sleep(0.25)
        raise AssertionError("no Raft leader elected among coord-1..3")

    def admin_get(self, path: str) -> dict:
        url = self.leader_admin_url()
        with urllib.request.urlopen(f"{url}{path}", timeout=5.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def admin_post(self, path: str, payload: dict) -> dict:
        url = self.leader_admin_url()
        req = urllib.request.Request(
            f"{url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return json.loads(resp.read().decode("utf-8"))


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


def _predict_tier2_stage_for_drand_round(
    drand_kp: KeyPair,
    roster_leaves: list[control_pb2.RosterLeaf],
    round_id: int,
    commit_drand_round: int,
    target_peer_id: str,
) -> int | None:
    """Byte-for-byte pure-function mirror of Go's VRF Tier 2 shuffle to choose a drand round
    where target_peer_id legitimately lands on interior stage 1 or 2 of the 4-stage pipeline."""
    sorted_roster = sorted(roster_leaves, key=lambda l: l.identity.peer_id)
    roster_root = compute_roster_merkle_root(sorted_roster)
    reveal_round = commit_drand_round + 2
    sig = drand_kp.sign_domain("dmoe.drand.quicknet.v1", struct.pack(">Q", reveal_round))
    rand_bytes = hashlib.sha256(sig).digest()
    seed = derive_round_seed(round_id, roster_root, rand_bytes)

    by_region: dict[str, list[control_pb2.RosterLeaf]] = {}
    for l in sorted_roster:
        if l.eligible_tier == control_pb2.TIER_2:
            by_region.setdefault(l.identity.region or "global-unknown", []).append(l)

    for reg in sorted(by_region.keys()):
        candidates = by_region[reg]
        distinct_asns = {c.identity.asn for c in candidates if c.identity.asn != 0}
        if len(candidates) < 4 or len(distinct_asns) < 4:
            continue
        shuffled = _shuffle_by_vrf(seed, f"tier2-region:{reg}", candidates)
        chosen: list[control_pb2.RosterLeaf] = []
        used_asns: set[int] = set()
        used_pfxs: set[str] = set()
        for cand in shuffled:
            if cand.identity.asn == 0 or not cand.identity.ip_prefix:
                continue
            if cand.identity.asn in used_asns or cand.identity.ip_prefix in used_pfxs:
                continue
            chosen.append(cand)
            used_asns.add(cand.identity.asn)
            used_pfxs.add(cand.identity.ip_prefix)
            if len(chosen) == 4:
                break
        if len(chosen) == 4:
            for stage_idx, leaf in enumerate(chosen):
                if leaf.identity.peer_id == target_peer_id:
                    return stage_idx
    return None


def _snapshot_quic_bytes() -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for svc in ALL_WORKERS:
        info = _mesh_admin_rpc(f"{svc}-mesh", {"cmd": "info"})
        out[svc] = {
            "gossip_bytes_sent": int(info.get("gossip_bytes_sent", 0)),
            "gossip_bytes_recv": int(info.get("gossip_bytes_recv", 0)),
            "sth_bytes_sent": int(info.get("sth_bytes_sent", 0)),
            "sth_bytes_recv": int(info.get("sth_bytes_recv", 0)),
            "delta_bytes_sent": int(info.get("delta_bytes_sent", 0)),
            "delta_bytes_recv": int(info.get("delta_bytes_recv", 0)),
            "envelopes_sent": int(info.get("envelopes_sent", 0)),
            "envelopes_recv": int(info.get("envelopes_recv", 0)),
            "envelopes_deduped": int(info.get("envelopes_deduped", 0)),
            "pipeline_bytes_sent": int(info.get("pipeline_bytes_sent", 0)),
            "pipeline_bytes_recv": int(info.get("pipeline_bytes_recv", 0)),
            "pipeline_frames_sent": int(info.get("pipeline_frames_sent", 0)),
            "pipeline_frames_recv": int(info.get("pipeline_frames_recv", 0)),
        }
    return out


def _eval_initial_val_loss(model_cfg: MoEConfig) -> float:
    torch.manual_seed(42)
    m = FineGrainedMoEModel(model_cfg).eval()
    loader = _deterministic_batch_loader(vocab=model_cfg.vocab_size, seq_len=16, batch_size=4)
    total = 0.0
    with torch.no_grad():
        for i in range(4):
            x, y = loader(99000 + i * 64, 64)
            _, loss, _ = m(x, targets=y)
            assert loss is not None
            total += float(loss.item())
    return total / 4.0


def test_e2e_chaos_live_docker_compose_containers(tmp_path: pathlib.Path) -> None:
    """Boot the real sim/docker-compose.yml cluster and verify live tc/netem + ALL 6 chaos scenarios."""
    # Preflight Docker access (fail loudly if daemon is unreachable / permission denied).
    info = _docker("info", "--format", "{{.ServerVersion}}", check=False)
    assert info.returncode == 0, (
        f"Docker daemon is not accessible (rc={info.returncode}): {info.stderr.strip()}"
    )

    t_start = time.monotonic()
    inspector: CoordinatorInspector | None = None
    extra_clients: list[CoordinatorGRPCClient] = []

    try:
        _compose("down", "-v", "--remove-orphans", check=False)
        for img_svc in ("coord-1", "tier1-pc-1-mesh", "tier1-pc-1", "netem-init"):
            res = _compose("build", img_svc, check=False)
            if res.returncode != 0:
                res = _compose("build", img_svc, check=False)
            assert res.returncode == 0, f"build {img_svc} failed:\n{res.stdout}\n{res.stderr}"
        _compose("up", "-d", "--no-build")

        # 0. Wait for pki-init and netem-init one-shot containers to exit 0.
        pki_cid = _container_id("pki-init")
        pki_wait = _docker("wait", pki_cid)
        assert pki_wait.stdout.strip() == "0", (
            f"pki-init failed:\n{_docker('logs', pki_cid, check=False).stdout}"
        )

        netem_cid = _container_id("netem-init")
        wait_res = _docker("wait", netem_cid)
        assert wait_res.stdout.strip() == "0", (
            f"netem-init failed:\n{_docker('logs', netem_cid, check=False).stdout}"
        )

        # 1. Verify all 3 Raft coordinators and all 12 Python workers booted & connected over mTLS.
        for coord_svc, _, _ in COORD_SERVICES:
            logs = _wait_log(coord_svc, "dmoe-coordinator ready:", timeout=60.0)
            assert "dmoe-coordinator ready:" in logs, f"{coord_svc} failed to boot:\n{logs}"
        for worker_svc in ALL_WORKERS:
            logs = _wait_log(worker_svc, "dmoe-worker ready", timeout=60.0)
            assert "dmoe-worker ready" in logs, f"{worker_svc} failed to boot:\n{logs}"

        # 2. Assert REAL live `tc qdisc show dev eth0` rules across all 3 tiers (150/50/15 Mbps + RTT/jitter).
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

        # 3. Assert every Python worker container preserves strict rootless sandbox hardening.
        for svc in ("tier1-pc-1", "tier1-pc-2", "tier1-pc-3", "tier2-pc-1", "tier2-pc-3", "tier3-pc-1"):
            cid = _container_id(svc)
            cfg = json.loads(_docker("inspect", cid).stdout)[0]
            assert cfg["Config"]["User"] == "10001:10001"
            assert cfg["HostConfig"]["ReadonlyRootfs"] is True
            assert "ALL" in (cfg["HostConfig"]["CapDrop"] or [])

        # 4. Extract mTLS certs & manifest from cluster-pki and build real CoordinatorInspector!
        pki_dir = tmp_path / "pki"
        peer_manifest = _extract_pki_from_cluster(pki_dir)
        peer_to_svc = {pid: name for name, pid in peer_manifest.items()}
        inspector = CoordinatorInspector(pki_dir)

        # Confirm mTLS gRPC works directly against the live 3-node Raft cluster.
        init_sth = inspector.grpc.get_signed_tree_head()
        assert len(init_sth.coordinator_pub_key) == 32

        # Wire all 12 Rust `*-mesh` sidecars into a live Iroh QUIC P2P mesh for lightweight
        # STH + Equivocation gossip, and scope SparseLoCo delta gossip STRICTLY to active
        # Tier 1 expert-group peers (Tier 2 & Tier 3 stay STH-only so zero weight deltas leak to Tier 3!).
        mesh_addrs: dict[str, dict] = {}
        for svc in ALL_WORKERS:
            mi = _mesh_admin_rpc(f"{svc}-mesh", {"cmd": "info"})
            assert mi.get("ok"), f"mesh info failed for {svc}: {mi}"
            mesh_addrs[svc] = mi["endpoint_addr"]
        for svc_a in ALL_WORKERS:
            for svc_b in ALL_WORKERS:
                if svc_a != svc_b:
                    _mesh_admin_rpc(
                        f"{svc_a}-mesh", {"cmd": "register_peer", "addr": mesh_addrs[svc_b]}
                    )
        tier1_addrs = [mesh_addrs[s] for s in TIER1_SERVICES]
        for svc in TIER1_SERVICES:
            _mesh_admin_rpc(
                f"{svc}-mesh",
                {"cmd": "set_delta_group_peers", "expert_group_id": 0, "addrs": tier1_addrs},
            )
        for svc in TIER2_SERVICES + TIER3_SERVICES:
            _mesh_admin_rpc(f"{svc}-mesh", {"cmd": "set_sth_only_mode", "enabled": True})

        def _register_pipeline_routes_for_round(round_id: int) -> list[tuple[int, str, str]]:
            """Read revealed Tier 2 pipeline assignments from Raft, wait until all 4 stages
            have opened their local RecvPipelineTensor UDS streams (`tier2_pipeline_started`),
            and then register QUIC stage routes so zero warmup frames are dropped."""
            rs = inspector.admin_get(f"/round_state?round_id={round_id}")
            asgns = rs.get("assignments", {})
            stage_tuples: list[tuple[int, str, str]] = []
            pipes: dict[int, list[tuple[int, str, str]]] = {}
            for pid, info_a in asgns.items():
                if int(info_a["tier"]) == int(control_pb2.TIER_2) and int(info_a["pipeline_id"]) > 0:
                    svc_name = peer_to_svc.get(pid, "")
                    if svc_name:
                        pipes.setdefault(int(info_a["pipeline_id"]), []).append(
                            (int(info_a["pipeline_stage_index"]), svc_name, pid)
                        )
            for pipe_id, stages in pipes.items():
                stages.sort(key=lambda x: x[0])
                stage_svcs = [svc_name for _, svc_name, _ in stages]
                # Wait up to 3.0s (well inside stage 0's 8.0s _send_with_route_wait window and
                # leaving >= 3.5s before the 6.5s wave cutoff) until ALL 4 stages have opened
                # RecvPipelineTensor (`tier2_pipeline_started`), guaranteeing zero dropped warmup frames.
                started_svcs: set[str] = set()
                t_rw = time.monotonic()
                route_wait_deadline = t_rw + 3.0
                while time.monotonic() < route_wait_deadline and len(started_svcs) < len(stage_svcs):
                    res = _compose("logs", "--no-color", "--tail", "40", *stage_svcs, check=False)
                    combined = (res.stdout or "") + "\n" + (res.stderr or "")
                    for line in combined.splitlines():
                        idx = line.find("DMOE_EVENT ")
                        if idx < 0:
                            continue
                        try:
                            ev = json.loads(line[idx + len("DMOE_EVENT ") :].strip())
                        except json.JSONDecodeError:
                            continue
                        if ev.get("type") == "tier2_pipeline_started" and int(ev.get("round_id", -1)) == round_id:
                            sname = peer_to_svc.get(ev.get("peer_id", ""), "")
                            if sname:
                                started_svcs.add(sname)
                    if len(started_svcs) < len(stage_svcs):
                        time.sleep(0.08)
                print(
                    f"[routes] round={round_id} pipe={pipe_id} stage_svcs={stage_svcs} "
                    f"started={sorted(started_svcs)} waited={time.monotonic() - t_rw:.2f}s",
                    flush=True,
                )
                if len(started_svcs) < len(stage_svcs):
                    missing_svcs = [s for s in stage_svcs if s not in started_svcs]
                    tail = _compose("logs", "--no-color", "--tail", "15", *missing_svcs, check=False)
                    print(f"[routes-missing] round={round_id} missing={missing_svcs}:\n{tail.stdout}", flush=True)
                time.sleep(0.1)
                # Register downstream stages FIRST (3 -> 2 -> 1 -> 0) so every downstream
                # `mesh-daemon` authorizes upstream peers BEFORE Stage 0 learns its outbound route!
                for s_idx, svc_name, pid in reversed(stages):
                    for other_idx, other_svc, _ in stages:
                        if other_idx != s_idx:
                            _mesh_admin_rpc(
                                f"{svc_name}-mesh",
                                {
                                    "cmd": "register_pipeline_stage",
                                    "round_id": round_id,
                                    "pipeline_id": pipe_id,
                                    "stage_index": other_idx,
                                    "addr": mesh_addrs[other_svc],
                                },
                            )
                for s_idx, svc_name, pid in stages:
                    stage_tuples.append((s_idx, svc_name, pid))
            return stage_tuples

        # Wait for all 12 live containers to register telemetry via real mTLS gRPC in Raft FSM.
        worker_peer_ids = [peer_manifest[s] for s in ALL_WORKERS]
        reg_deadline = time.monotonic() + 30.0
        while time.monotonic() < reg_deadline:
            admitted = set(inspector.admin_get("/peers").get("peers", []))
            if all(pid in admitted for pid in worker_peer_ids):
                break
            time.sleep(0.3)
        admitted = set(inspector.admin_get("/peers").get("peers", []))
        missing = [s for s in ALL_WORKERS if peer_manifest[s] not in admitted]
        assert not missing, f"workers failed to submit mTLS telemetry to Raft cluster: {missing}"

        # Graduate all 12 containers out of Tier 3 probation via Raft (probation_rounds=1).
        inspector.admin_post("/clean_round", {"round_id": 0, "peer_ids": worker_peer_ids})

        # =====================================================================
        # SCENARIO A: >= 3 Live Heterogeneous DyLU Rounds over Real tc/netem
        # =====================================================================
        model_cfg = MoEConfig(
            vocab_size=48,
            d_model=48,
            n_heads=4,
            n_layers=4,
            num_experts=4,
            top_k=2,
            expert_hidden_dim=48,
            max_seq_len=32,
        )
        init_val_loss = _eval_initial_val_loss(model_cfg)
        val_loss_trajectory: list[float] = [round(init_val_loss, 6)]
        quic_before_a = _snapshot_quic_bytes()
        t_scen_a = time.monotonic()
        scen_a_total_tokens = 0
        scen_a_verified_manifests = 0
        scen_a_steps_by_worker: dict[str, int] = {s: 0 for s in TIER1_SERVICES}

        for r_id in (1, 2, 3):
            inspector.admin_post(
                "/enqueue_shards",
                {
                    "round_id": r_id,
                    "count": 48,
                    "base_offset": (r_id - 1) * 48 * 64,
                    "tokens_per_shard": 64,
                },
            )
            rev = inspector.admin_post(
                "/commit_and_reveal",
                {
                    "round_id": r_id,
                    "commit_drand_round": 100 + r_id,
                    "checkpoint_blake3": f"blake3:round{r_id}",
                },
            )
            assert rev["ok"] and rev["roster_size"] >= 12
            _register_pipeline_routes_for_round(r_id)

            round_losses: list[float] = []
            round_leases = {}
            for svc in TIER1_SERVICES:
                ev = _wait_worker_event(svc, "tier1_round_complete", round_id=r_id, timeout=35.0)
                assert ev["steps"] > 0 and ev["tokens"] > 0, f"{svc} did zero work in round {r_id}: {ev}"
                assert len(ev["acked_manifest"]) > 0, f"{svc} missing acked_manifest in round {r_id}"
                scen_a_total_tokens += int(ev["tokens"])
                scen_a_steps_by_worker[svc] += int(ev["steps"])
                round_losses.append(float(ev["val_loss"]))

            # Verify every Tier 1 worker's acked (shard_id, fencing_token) manifest matches Raft FSM!
            leases_resp = inspector.admin_get(f"/round_leases?round_id={r_id}")
            round_leases = {s["shard_id"]: s for s in leases_resp.get("shards", [])}
            for svc in TIER1_SERVICES:
                ev = _wait_worker_event(svc, "tier1_round_complete", round_id=r_id, timeout=5.0)
                for entry in ev["acked_manifest"]:
                    raft_shard = round_leases.get(entry["shard_id"])
                    assert raft_shard is not None, f"shard {entry['shard_id']} not found in Raft FSM"
                    assert raft_shard["status"] == "committed"
                    assert int(raft_shard["fencing_token"]) == int(entry["fencing_token"])
                    assert raft_shard["holder_peer_id"] == peer_manifest[svc]
                    scen_a_verified_manifests += 1

            # Also confirm Tier 3 workers ran stateless tasks cleanly.
            for svc in TIER3_SERVICES[:2]:
                t3_ev = _wait_worker_event(svc, "tier3_round_complete", round_id=r_id, timeout=20.0)
                assert int(t3_ev["tasks_completed"]) > 0

            val_loss_trajectory.append(round(sum(round_losses) / len(round_losses), 6))
            inspector.admin_post("/clean_round", {"round_id": r_id, "peer_ids": worker_peer_ids})

        scen_a_elapsed = time.monotonic() - t_scen_a
        effective_tokens_per_sec = scen_a_total_tokens / max(0.001, scen_a_elapsed)
        quic_after_a = _snapshot_quic_bytes()

        tier1_gossip_bytes = sum(
            (quic_after_a[s]["gossip_bytes_sent"] - quic_before_a[s]["gossip_bytes_sent"])
            + (quic_after_a[s]["gossip_bytes_recv"] - quic_before_a[s]["gossip_bytes_recv"])
            for s in TIER1_SERVICES
        )
        tier2_pipeline_bytes = sum(
            (quic_after_a[s]["pipeline_bytes_sent"] - quic_before_a[s]["pipeline_bytes_sent"])
            + (quic_after_a[s]["pipeline_bytes_recv"] - quic_before_a[s]["pipeline_bytes_recv"])
            for s in TIER2_SERVICES
        )
        tier3_gossip_bytes = sum(
            (quic_after_a[s]["gossip_bytes_sent"] - quic_before_a[s]["gossip_bytes_sent"])
            + (quic_after_a[s]["gossip_bytes_recv"] - quic_before_a[s]["gossip_bytes_recv"])
            for s in TIER3_SERVICES
        )

        monotonic_loss_decrease = all(
            val_loss_trajectory[i] > val_loss_trajectory[i + 1]
            for i in range(len(val_loss_trajectory) - 1)
        )
        assert monotonic_loss_decrease, (
            f"Scenario A validation loss did not decrease monotonically: {val_loss_trajectory}"
        )
        assert tier1_gossip_bytes > 0, "Scenario A observed 0 real Iroh QUIC gossip wire bytes on Tier 1!"
        assert tier2_pipeline_bytes > 0, (
            "Scenario A observed 0 real Iroh QUIC pipeline wire bytes on Tier 2!\n"
            + _compose("logs", "--no-color", "--tail", "25", *TIER2_SERVICES, check=False).stdout
        )
        assert scen_a_verified_manifests > 0
        scen_a_passed = (
            monotonic_loss_decrease
            and tier1_gossip_bytes > 0
            and tier2_pipeline_bytes > 0
            and scen_a_verified_manifests > 0
        )

        # =====================================================================
        # SCENARIO B: Real Zombie Lease via `docker kill -s SIGSTOP` / `SIGCONT`
        # =====================================================================
        t1_pc2_cid = _container_id("tier1-pc-2")
        t1_pc2_pid = peer_manifest["tier1-pc-2"]
        inspector.admin_post(
            "/enqueue_shards",
            {"round_id": 4, "count": 40, "base_offset": 4000, "tokens_per_shard": 64},
        )
        inspector.admin_post(
            "/commit_and_reveal",
            {"round_id": 4, "commit_drand_round": 204, "checkpoint_blake3": "blake3:round4"},
        )
        _register_pipeline_routes_for_round(4)

        frozen_shard_id = ""
        for _attempt in range(4):
            # Poll Raft FSM until tier1-pc-2 actively holds a shard with fencing_token == 1.
            lease_deadline = time.monotonic() + 12.0
            candidate_shard = ""
            while time.monotonic() < lease_deadline:
                shards = inspector.admin_get("/round_leases?round_id=4").get("shards", [])
                for s in shards:
                    if (
                        s.get("status") == "leased"
                        and s.get("holder_peer_id") == t1_pc2_pid
                        and int(s.get("fencing_token", 0)) == 1
                    ):
                        candidate_shard = s["shard_id"]
                        break
                if candidate_shard:
                    break
                time.sleep(0.05)
            assert candidate_shard, "tier1-pc-2 never acquired an active token=1 lease in Round 4"

            _docker("kill", "-s", "SIGSTOP", t1_pc2_cid)
            # Confirm in Raft FSM that the shard is STILL leased by tier1-pc-2 at token=1 after SIGSTOP!
            post_stop_shards = {
                s["shard_id"]: s
                for s in inspector.admin_get("/round_leases?round_id=4").get("shards", [])
            }
            cur = post_stop_shards.get(candidate_shard, {})
            if (
                cur.get("status") == "leased"
                and cur.get("holder_peer_id") == t1_pc2_pid
                and int(cur.get("fencing_token", 0)) == 1
            ):
                frozen_shard_id = candidate_shard
                break
            _docker("kill", "-s", "SIGCONT", t1_pc2_cid)

        assert frozen_shard_id, "failed to pause tier1-pc-2 while holding an uncommitted token=1 lease"

        # Wait past lease_ttl (2.5s) and assert another live container claims fencing_token >= 2!
        reclaim_deadline = time.monotonic() + 12.0
        reclaimer_peer = ""
        reclaimed_token = 0
        while time.monotonic() < reclaim_deadline:
            shards = {
                s["shard_id"]: s
                for s in inspector.admin_get("/round_leases?round_id=4").get("shards", [])
            }
            s = shards.get(frozen_shard_id, {})
            if int(s.get("fencing_token", 0)) >= 2 and s.get("holder_peer_id") != t1_pc2_pid:
                reclaimer_peer = s["holder_peer_id"]
                reclaimed_token = int(s["fencing_token"])
                break
            time.sleep(0.1)
        assert reclaimed_token >= 2 and reclaimer_peer != t1_pc2_pid, (
            f"frozen shard {frozen_shard_id} was not reclaimed with token>=2 by another live container"
        )

        # Resume tier1-pc-2 -> must log REJECT_STALE for token=1 and exclude it from its signed manifest!
        _docker("kill", "-s", "SIGCONT", t1_pc2_cid)

        reject_ev = _wait_worker_event("tier1-pc-2", "reject_stale", round_id=4, timeout=20.0)
        assert reject_ev["shard_id"] == frozen_shard_id
        assert int(reject_ev["fencing_token"]) == 1
        assert int(reject_ev["highest_token"]) >= 2

        t1_pc2_logs = _compose("logs", "tier1-pc-2", check=False).stdout
        assert f"REJECT_STALE round=4 shard={frozen_shard_id} token=1" in t1_pc2_logs

        r4_complete_ev = _wait_worker_event("tier1-pc-2", "tier1_round_complete", round_id=4, timeout=25.0)
        stale_in_manifest = any(
            m["shard_id"] == frozen_shard_id and int(m["fencing_token"]) == 1
            for m in r4_complete_ev.get("acked_manifest", [])
        )
        assert not stale_in_manifest, (
            f"stale (shard={frozen_shard_id}, token=1) leaked into tier1-pc-2's signed outer manifest!"
        )
        # Ensure fast Tier 1 peers finish Round 4 too before proceeding.
        for svc in ("tier1-pc-1", "tier1-pc-3"):
            _wait_worker_event(svc, "tier1_round_complete", round_id=4, timeout=25.0)

        scen_b_passed = (
            reclaimed_token >= 2
            and reject_ev["shard_id"] == frozen_shard_id
            and int(reject_ev["fencing_token"]) == 1
            and not stale_in_manifest
        )

        # =====================================================================
        # SCENARIO C: Real Mid-Round Tier 2 Crash (`docker kill tier2-pc-3`) & Spillover
        # =====================================================================
        t2_pc3_pid = peer_manifest["tier2-pc-3"]
        t2_pc3_cid = _container_id("tier2-pc-3")
        # Ensure all 5 Tier 2 peers are ACTIVE before Scenario C so a full 4-stage pipeline forms.
        rehab_peers: list[str] = []
        for s in TIER2_SERVICES:
            rec_s = inspector.admin_get(f"/peer_reliability?peer_id={peer_manifest[s]}")
            if int(rec_s["status"]) != int(control_pb2.PEER_STATUS_ACTIVE):
                rehab_peers.append(peer_manifest[s])
        if rehab_peers:
            # Graduate any Tier 2 peer that dipped below 0.0 during earlier rounds back to ACTIVE.
            for k in range(15):
                inspector.admin_post("/clean_round", {"round_id": 4000 + k, "peer_ids": rehab_peers})
                if all(
                    int(inspector.admin_get(f"/peer_reliability?peer_id={p}")["status"])
                    == int(control_pb2.PEER_STATUS_ACTIVE)
                    for p in rehab_peers
                ):
                    break

        rel_before_c = inspector.admin_get(f"/peer_reliability?peer_id={t2_pc3_pid}")
        score_before_c = float(rel_before_c["score"])

        # Ensure Round 4's wall-clock window has finished on all Tier 2 workers before revealing Round 5,
        # so all 4 pipeline stages enter Round 5 cleanly in ~0.5s with zero carry-over from Round 4.
        r4_roster_resp = inspector.grpc.get_round_roster(4)
        r4_end_wall = (
            float(r4_roster_resp.vrf_commitment.round_start_unix_ms) / 1000.0
            + float(r4_roster_resp.vrf_commitment.round_duration_sec)
            + 0.8
        )
        if time.time() < r4_end_wall:
            time.sleep(r4_end_wall - time.time())

        # Build the exact current RosterLeaf list from Round 4 roster + live Raft FSM reliability state,
        # then pick a genuine commit_drand_round where VRF places tier2-pc-3 on interior stage 1 or 2.
        live_roster_c: list[control_pb2.RosterLeaf] = []
        for leaf in r4_roster_resp.roster:
            cp = control_pb2.RosterLeaf()
            cp.CopyFrom(leaf)
            rec = inspector.admin_get(f"/peer_reliability?peer_id={cp.identity.peer_id}")
            cp.reliability_score = float(rec["score"])
            cp.consecutive_clean_rounds = int(rec["consecutive_clean_rounds"])
            if int(rec["status"]) == int(control_pb2.PEER_STATUS_PROBATION):
                cp.eligible_tier = control_pb2.TIER_PROBATION
            elif peer_to_svc.get(cp.identity.peer_id, "").startswith("tier2-"):
                cp.eligible_tier = control_pb2.TIER_2
            live_roster_c.append(cp)

        drand_kp = KeyPair.from_seed(bytes.fromhex(MOCK_DRAND_SEED_HEX))
        scen_c_round = 5
        chosen_drand_c: int | None = None
        for cand_drand in range(300, 380):
            st_idx = _predict_tier2_stage_for_drand_round(
                drand_kp, live_roster_c, scen_c_round, cand_drand, t2_pc3_pid
            )
            if st_idx in (1, 2):
                chosen_drand_c = cand_drand
                break
        assert chosen_drand_c is not None, "could not find VRF drand round placing tier2-pc-3 at interior stage"

        inspector.admin_post(
            "/enqueue_shards",
            {"round_id": scen_c_round, "count": 40, "base_offset": 8000, "tokens_per_shard": 64},
        )
        inspector.admin_post(
            "/commit_and_reveal",
            {
                "round_id": scen_c_round,
                "commit_drand_round": chosen_drand_c,
                "checkpoint_blake3": f"blake3:round{scen_c_round}",
            },
        )
        pipe_stages_c = _register_pipeline_routes_for_round(scen_c_round)

        # Verify via real mTLS gRPC GetTierAssignment that tier2-pc-3 is an interior Tier 2 stage!
        t2_pc3_asgn = inspector.grpc.get_tier_assignment(scen_c_round, peer_id=t2_pc3_pid)
        assert t2_pc3_asgn.assigned_tier == control_pb2.TIER_2, (
            f"tier2-pc-3 assigned {t2_pc3_asgn.assigned_tier} instead of TIER_2; "
            f"rel_before_c={rel_before_c}, "
            f"pred_root={compute_roster_merkle_root(sorted(live_roster_c, key=lambda l: l.identity.peer_id)).hex()[:16]}, "
            f"r5_root={t2_pc3_asgn.vrf_commitment.roster_merkle_root.hex()[:16]}"
        )
        assert int(t2_pc3_asgn.pipeline_stage_index) in (1, 2)
        victim_stage = int(t2_pc3_asgn.pipeline_stage_index)
        pipeline_svcs_c = [svc for _, svc, _ in pipe_stages_c]
        surviving_t2_svcs = [svc for svc in pipeline_svcs_c if svc != "tier2-pc-3"]
        assert len(surviving_t2_svcs) == 3

        # All 4 pipeline containers already emitted `tier2_pipeline_started` during route registration;
        # wait briefly so real microbatch waves traverse QUIC before abruptly killing tier2-pc-3.
        time.sleep(0.7)

        t_kill_c = time.monotonic()
        _docker("kill", t2_pc3_cid)

        # Poll Raft FSM until corroborated neighbor FaultReports apply the -0.25 penalty!
        fault_deadline = time.monotonic() + 20.0
        penalty_applied_c = False
        accepted_fault_reporters: list[int] = []
        score_after_c = score_before_c
        while time.monotonic() < fault_deadline:
            rs5 = inspector.admin_get(f"/round_state?round_id={scen_c_round}")
            faults5 = rs5.get("faults", [])
            for f in faults5:
                if f.get("accused_peer_id") == t2_pc3_pid and f.get("penalty_applied"):
                    penalty_applied_c = True
                    accepted_fault_reporters = sorted(int(k) for k in f.get("reporter_stages", {}).keys())
                    break
            if penalty_applied_c:
                rel_after_c = inspector.admin_get(f"/peer_reliability?peer_id={t2_pc3_pid}")
                score_after_c = float(rel_after_c["score"])
                break
            time.sleep(0.15)
        fail_fast_recovery_sec = time.monotonic() - t_kill_c

        assert penalty_applied_c, f"corroborated neighbor FaultReports did not penalize tier2-pc-3: {rs5}"
        assert set(accepted_fault_reporters) == {victim_stage - 1, victim_stage + 1}, (
            f"expected both adjacent stages {{{victim_stage-1}, {victim_stage+1}}} to report, got {accepted_fault_reporters}"
        )
        score_delta_c = round(score_after_c - score_before_c, 4)
        assert score_delta_c == -0.25, (
            f"expected tier2-pc-3 score drop of -0.25, got {score_before_c} -> {score_after_c} (delta={score_delta_c})"
        )

        # Assert all 3 surviving Tier 2 pipeline containers executed > 0 real Tier 3 spillover tasks!
        spillover_tasks_by_svc: dict[str, int] = {}
        for svc in surviving_t2_svcs:
            sp_ev = _wait_worker_event(svc, "tier2_spillover_complete", round_id=scen_c_round, timeout=25.0)
            tasks_done = int(sp_ev["tasks_completed"])
            assert tasks_done > 0, f"surviving Tier 2 worker {svc} executed 0 spillover tasks: {sp_ev}"
            spillover_tasks_by_svc[svc] = tasks_done

        for svc in TIER1_SERVICES:
            _wait_worker_event(svc, "tier1_round_complete", round_id=scen_c_round, timeout=25.0)

        scen_c_passed = (
            penalty_applied_c
            and score_delta_c == -0.25
            and all(v > 0 for v in spillover_tasks_by_svc.values())
        )

        # =====================================================================
        # SCENARIO D: Regional ASN Sybil (4 Tier 2 peers sharing AS64999)
        # =====================================================================
        sybil_names = ("sybil-pc-1", "sybil-pc-2", "sybil-pc-3", "sybil-pc-4")
        sybil_peer_ids: list[str] = []
        for idx, sname in enumerate(sybil_names):
            cli = inspector.make_grpc_client(sname)
            extra_clients.append(cli)
            spid = cli.keypair.peer_id()
            sybil_peer_ids.append(spid)
            ack = cli.submit_telemetry(
                control_pb2.TelemetryReport(
                    identity=control_pb2.PeerIdentity(
                        peer_id=spid,
                        ed25519_pub_key=cli.keypair.public_key(),
                        iroh_node_id=f"iroh-sybil-{idx}",
                        gpu_arch="sm_86",
                        region="eu-sybil",
                        asn=64999,
                        ip_prefix=f"198.18.{idx + 1}.0/24",
                    ),
                    vram_mb=12288,
                    system_ram_mb=32768,
                    sustained_upload_mbps=50.0,
                    sustained_download_mbps=200.0,
                    rtt_to_coordinator_ms=20.0,
                    jitter_p95_ms=8.0,
                    benchmark_step_latency_ms=100.0,
                    timestamp_unix_ms=int(time.time() * 1000),
                )
            )
            assert ack.accepted

        inspector.admin_post("/clean_round", {"round_id": 5, "peer_ids": sybil_peer_ids})
        inspector.admin_post(
            "/enqueue_shards",
            {"round_id": 6, "count": 30, "base_offset": 12000, "tokens_per_shard": 64},
        )
        inspector.admin_post(
            "/commit_and_reveal",
            {"round_id": 6, "commit_drand_round": 406, "checkpoint_blake3": "blake3:round6"},
        )
        _register_pipeline_routes_for_round(6)

        sybil_pipelines_formed = 0
        sybil_tiers: list[int] = []
        for spid in sybil_peer_ids:
            asgn = inspector.grpc.get_tier_assignment(6, peer_id=spid)
            sybil_tiers.append(int(asgn.assigned_tier))
            if int(asgn.assigned_tier) == int(control_pb2.TIER_2) and int(asgn.pipeline_id) > 0:
                sybil_pipelines_formed += 1

        assert sybil_pipelines_formed == 0, (
            f"ASN Sybil bucket AS64999 illegally formed {sybil_pipelines_formed} Tier 2 pipelines!"
        )
        assert all(t == int(control_pb2.TIER_3) for t in sybil_tiers), (
            f"expected all 4 AS64999 Sybil peers to fall back to TIER_3, got {sybil_tiers}"
        )
        for svc in TIER1_SERVICES:
            _wait_worker_event(svc, "tier1_round_complete", round_id=6, timeout=25.0)
        scen_d_passed = sybil_pipelines_formed == 0 and all(t == int(control_pb2.TIER_3) for t in sybil_tiers)

        # =====================================================================
        # SCENARIO E: Byzantine Multi-Krum Clipping & Live Replay Audit Eviction
        # =====================================================================
        byz_loud_cli = inspector.make_grpc_client("byz-loud")
        byz_stealth_cli = inspector.make_grpc_client("byz-stealth")
        extra_clients.extend([byz_loud_cli, byz_stealth_cli])
        byz_loud_pid = byz_loud_cli.keypair.peer_id()
        byz_stealth_pid = byz_stealth_cli.keypair.peer_id()

        for idx, (cli, asn, vram, ram, up_mbps, rtt_ms) in enumerate(
            (
                (byz_loud_cli, 65901, 24576, 65536, 150.0, 20.0),
                (byz_stealth_cli, 65902, 6144, 16384, 15.0, 70.0),
            )
        ):
            ack = cli.submit_telemetry(
                control_pb2.TelemetryReport(
                    identity=control_pb2.PeerIdentity(
                        peer_id=cli.keypair.peer_id(),
                        ed25519_pub_key=cli.keypair.public_key(),
                        iroh_node_id=f"iroh-byz-{idx}",
                        gpu_arch="sm_89",
                        region="global",
                        asn=asn,
                        ip_prefix=f"198.19.{idx + 1}.0/24",
                    ),
                    vram_mb=vram,
                    system_ram_mb=ram,
                    sustained_upload_mbps=up_mbps,
                    sustained_download_mbps=300.0,
                    rtt_to_coordinator_ms=rtt_ms,
                    jitter_p95_ms=5.0,
                    benchmark_step_latency_ms=40.0,
                    timestamp_unix_ms=int(time.time() * 1000),
                )
            )
            assert ack.accepted
        inspector.admin_post(
            "/clean_round", {"round_id": 6, "peer_ids": [byz_loud_pid, byz_stealth_pid]}
        )

        # Round 7: Enqueue shards + let byz-loud obtain a genuine coordinator-signed CommitAck
        # over real mTLS gRPC, then commit & reveal Round 7 and inject the loud poisoned
        # SparseLoCoEnvelope over real Iroh QUIC gossip while all 3 Tier 1 containers are active!
        inspector.admin_post(
            "/enqueue_shards",
            {"round_id": 7, "count": 200, "base_offset": 16000, "tokens_per_shard": 64},
        )
        byz_grant = byz_loud_cli.request_lease(round_id=7, peer_id=byz_loud_pid, expert_group_id=0)
        assert byz_grant.granted, "byz-loud failed to lease a shard in Round 7"
        byz_ack = byz_loud_cli.commit_lease(
            control_pb2.CommitRequest(
                round_id=7,
                peer_id=byz_loud_pid,
                shard_id=byz_grant.shard_id,
                fencing_token=byz_grant.fencing_token,
                tokens_processed=byz_grant.token_count,
                timestamp_unix_ms=int(time.time() * 1000),
            )
        )
        assert byz_ack.status == control_pb2.COMMIT_STATUS_ACCEPTED

        inspector.admin_post(
            "/commit_and_reveal",
            {"round_id": 7, "commit_drand_round": 507, "checkpoint_blake3": "blake3:round7"},
        )
        _register_pipeline_routes_for_round(7)

        # Wait ~1.5s so all 3 honest Tier 1 containers are mid-round with SubscribeDeltas active.
        time.sleep(1.5)

        # Build & sign massive poisoned SparseLoCoEnvelope (+250.0 pseudo-gradient spike).
        torch.manual_seed(42)
        base_m = FineGrainedMoEModel(model_cfg)
        theta_zero = {k: torch.zeros_like(v) for k, v in base_m.state_dict().items()}
        theta_poison = {k: torch.full_like(v, -250.0) for k, v in base_m.state_dict().items()}
        poison_chunks = SparseLoCoCompressor(topk_ratio=0.25).compress_pseudo_gradients(
            theta_zero, theta_poison
        )
        poison_env = dataplane_pb2.SparseLoCoEnvelope(
            round_id=7,
            expert_group_id=0,
            sender_peer_id=byz_loud_pid,
            sender_pub_key=byz_loud_cli.keypair.public_key(),
            total_tokens_processed=int(byz_ack.tokens_processed),
            inner_steps=1,
            compressed_deltas=poison_chunks,
            acked_manifest=[
                dataplane_pb2.AckedShardManifestEntry(
                    shard_id=byz_grant.shard_id,
                    fencing_token=byz_grant.fencing_token,
                    tokens_processed=byz_ack.tokens_processed,
                    coordinator_sig=byz_ack.coordinator_sig,
                )
            ],
            base_checkpoint_blake3="blake3:round7",
            created_unix_ms=int(time.time() * 1000),
        )
        sign_envelope(byz_loud_cli.keypair, poison_env)

        # Inject via tier1-pc-1-mesh (with deliver_local=True) so it traverses REAL tc/netem-shaped
        # Iroh QUIC strictly within Tier 1 expert_group 0 (zero weight delta bytes leaked to Tier 3!).
        gossip_inj = _mesh_admin_rpc(
            "tier1-pc-1-mesh",
            {
                "cmd": "gossip_envelope",
                "envelope_hex": poison_env.SerializeToString().hex(),
                "deliver_local": True,
            },
        )
        assert gossip_inj.get("ok") and int(gossip_inj.get("peers_contacted", 0)) >= 2

        # Assert live Multi-Krum inside the running Tier 1 containers clipped `byz-loud` cleanly!
        r7_clipped_workers = 0
        r7_val_losses: list[float] = []
        for svc in TIER1_SERVICES:
            ev7 = _wait_worker_event(svc, "tier1_round_complete", round_id=7, timeout=30.0)
            r7_val_losses.append(float(ev7["val_loss"]))
            if byz_loud_pid in ev7.get("rejected_peers", []):
                r7_clipped_workers += 1
        assert r7_clipped_workers == 3, (
            f"expected all 3 live Tier 1 containers to clip loud outlier {byz_loud_pid}, got {r7_clipped_workers}/3"
        )
        r7_mean_loss = sum(r7_val_losses) / len(r7_val_losses)
        assert r7_mean_loss < init_val_loss, (
            f"loud poisoned delta broke Round 7 convergence: r7_mean_loss={r7_mean_loss} >= init={init_val_loss}"
        )

        # Part E2: Construct a stealth tampered 12-step segment (tampered at exact step 7)
        # and register a real ReplayAuditChallenge assigned to live container `tier1-pc-1`!
        torch.manual_seed(42)
        init_w_42 = {
            k: v.detach().cpu().clone() for k, v in FineGrainedMoEModel(model_cfg).state_dict().items()
        }
        stealth_shards = [(i * 64, 64) for i in range(1, 13)]
        tamper_step = 7

        def _stealth_hook(step_idx: int, opt) -> None:
            if step_idx == tamper_step:
                with torch.no_grad():
                    first_key = sorted(opt.master_params.keys())[0]
                    opt.master_params[first_key].add_(0.05)

        stealth_trace = record_worker_segment(
            cfg=model_cfg,
            initial_weights=init_w_42,
            shard_offsets=stealth_shards,
            batch_loader=_deterministic_batch_loader(vocab=model_cfg.vocab_size, seq_len=16, batch_size=4),
            lr=2e-3,
            step_hook=_stealth_hook,
            device="cpu",
        )
        challenge_id = "docker-chaos-stealth-audit-7"
        audit_challenge = dataplane_pb2.ReplayAuditChallenge(
            challenge_id=challenge_id,
            round_id=7,
            target_peer_id=byz_stealth_pid,
            auditor_peer_id=peer_manifest["tier1-pc-1"],
            base_checkpoint_blake3="initial_seed_42",
            segment_start_step=0,
            segment_end_step=12,
            shard_manifest=[
                dataplane_pb2.AckedShardManifestEntry(
                    shard_id=f"stealth-shard-{i}",
                    fencing_token=i,
                    tokens_processed=64,
                )
                for i in range(1, 13)
            ],
            claimed_commitments=[stealth_trace.step_commitments[s] for s in range(1, 13)],
            issued_unix_ms=int(time.time() * 1000),
        )
        inspector.admin_post(
            "/register_audit_challenge",
            {"challenge_proto_b64": base64.b64encode(audit_challenge.SerializeToString()).decode("ascii")},
        )

        # Wait for live container `tier1-pc-1` to bisect to step 7 and post signed ReplayAuditVerdict!
        audit_ev = _wait_worker_event(
            "tier1-pc-1", "replay_audit_verdict", challenge_id=challenge_id, timeout=25.0
        )
        assert int(audit_ev["outcome"]) == int(dataplane_pb2.AUDIT_OUTCOME_CHEAT_DETECTED)
        assert int(audit_ev["divergent_step_index"]) == tamper_step
        assert audit_ev["target_evicted"] is True
        eviction_leaf_idx = int(audit_ev["log_leaf_index"])
        audit_latency_ms = float(audit_ev["audit_latency_ms"])

        # Query RFC 6962 Transparency Log directly via real mTLS gRPC GetLogEntry!
        eviction_entry = inspector.grpc.get_log_entry(eviction_leaf_idx)
        assert eviction_entry.entry_type == transparency_pb2.LOG_ENTRY_TYPE_AUDIT_EVICTION
        assert byz_stealth_pid.encode("utf-8") in bytes(eviction_entry.payload)
        assert f"step={tamper_step}".encode("utf-8") in bytes(eviction_entry.payload)

        # Confirm Raft FSM marked byz-stealth EVICTED and excludes it from Round 8's VRF roster!
        stealth_rel = inspector.admin_get(f"/peer_reliability?peer_id={byz_stealth_pid}")
        assert int(stealth_rel["status"]) == int(control_pb2.PEER_STATUS_EVICTED)

        inspector.admin_post(
            "/enqueue_shards",
            {"round_id": 8, "count": 12, "base_offset": 20000, "tokens_per_shard": 64},
        )
        inspector.admin_post(
            "/commit_and_reveal",
            {"round_id": 8, "commit_drand_round": 608, "checkpoint_blake3": "blake3:round8"},
        )
        r8_roster = inspector.grpc.get_round_roster(8)
        r8_peer_ids = {leaf.identity.peer_id for leaf in r8_roster.roster}
        assert byz_stealth_pid not in r8_peer_ids, (
            f"evicted Byzantine peer {byz_stealth_pid} was not banned from Round 8 VRF roster!"
        )
        scen_e_passed = (
            r7_clipped_workers == 3
            and r7_mean_loss < init_val_loss
            and int(audit_ev["divergent_step_index"]) == tamper_step
            and eviction_entry.entry_type == transparency_pb2.LOG_ENTRY_TYPE_AUDIT_EVICTION
            and byz_stealth_pid not in r8_peer_ids
        )

        # =====================================================================
        # SCENARIO F: Live Split-View STH Halt over Iroh QUIC -> Exit Code 86
        # =====================================================================
        coord_kp = KeyPair.from_seed(bytes.fromhex(CLUSTER_SEED_HEX))
        sth_a_hex = _sign_sth(coord_kp, 9999, b"honest-branch-A", int(time.time() * 1000)).hex()
        sth_b_hex = _sign_sth(coord_kp, 9999, b"rogue-branch-B", int(time.time() * 1000) + 10).hex()

        t_split = time.monotonic()
        _mesh_admin_rpc("tier1-pc-1-mesh", {"cmd": "observe_sth", "sth_hex": sth_a_hex})
        res_eq = _mesh_admin_rpc("tier1-pc-1-mesh", {"cmd": "observe_sth", "sth_hex": sth_b_hex})
        assert res_eq.get("equivocation_detected") is True
        assert res_eq.get("training_halted") is True

        halted_workers = 0
        emergency_ckpts_verified = 0
        for svc in ("tier1-pc-1", "tier1-pc-3"):
            cid = _container_id(svc)
            deadline = time.monotonic() + 15.0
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
            logs_f = _compose("logs", svc, check=False).stdout
            assert "emergency_equivocation_ckpt.safetensors" in logs_f, (
                f"{svc} did not log saving atomic emergency_equivocation_ckpt.safetensors!"
            )
            emergency_ckpts_verified += 1
        split_detect_ms = (time.monotonic() - t_split) * 1000.0
        scen_f_passed = halted_workers == 2 and emergency_ckpts_verified == 2

        # Snapshot final cumulative QUIC wire bytes across all tiers!
        quic_final = _snapshot_quic_bytes()
        tier1_final_gossip = sum(
            quic_final[s]["gossip_bytes_sent"] + quic_final[s]["gossip_bytes_recv"]
            for s in TIER1_SERVICES
        )
        tier2_final_gossip = sum(
            quic_final[s]["gossip_bytes_sent"] + quic_final[s]["gossip_bytes_recv"]
            for s in TIER2_SERVICES
        )
        tier3_final_gossip = sum(
            quic_final[s]["gossip_bytes_sent"] + quic_final[s]["gossip_bytes_recv"]
            for s in TIER3_SERVICES
        )
        tier3_final_delta = sum(
            quic_final[s]["delta_bytes_sent"] + quic_final[s]["delta_bytes_recv"]
            for s in TIER3_SERVICES
        )
        assert tier3_final_delta == 0, (
            f"Tier 3 STH-only peers must receive 0 SparseLoCo delta bytes, got {tier3_final_delta}"
        )
        assert tier3_final_gossip < 512 * 1024, (
            f"Tier 3 gossip wire bytes must stay in kilobytes (STHs only), got {tier3_final_gossip} bytes"
        )
        assert tier1_final_gossip < 64 * 1024 * 1024, (
            f"Tier 1 gossip wire bytes still amplified: {tier1_final_gossip} bytes"
        )
        per_tier_quic_wire_bytes = {
            "tier1_gossip_bytes": tier1_final_gossip,
            "tier1_delta_bytes": sum(
                quic_final[s]["delta_bytes_sent"] + quic_final[s]["delta_bytes_recv"]
                for s in TIER1_SERVICES
            ),
            "tier1_sth_bytes": sum(
                quic_final[s]["sth_bytes_sent"] + quic_final[s]["sth_bytes_recv"]
                for s in TIER1_SERVICES
            ),
            "tier2_pipeline_bytes": sum(
                quic_final[s]["pipeline_bytes_sent"] + quic_final[s]["pipeline_bytes_recv"]
                for s in TIER2_SERVICES
            ),
            "tier2_gossip_bytes": tier2_final_gossip,
            "tier3_gossip_bytes": tier3_final_gossip,
            "tier3_delta_bytes": tier3_final_delta,
            "tier3_sth_bytes": sum(
                quic_final[s]["sth_bytes_sent"] + quic_final[s]["sth_bytes_recv"]
                for s in TIER3_SERVICES
            ),
        }

        all_passed = all(
            (scen_a_passed, scen_b_passed, scen_c_passed, scen_d_passed, scen_e_passed, scen_f_passed)
        )
        assert all_passed

        report = {
            "status": "PASS",
            "mode": "live_docker_compose_containers",
            "compose_project": COMPOSE_PROJECT,
            "raft_cluster_nodes": len(COORD_SERVICES),
            "elapsed_sec": round(time.monotonic() - t_start, 2),
            "effective_tokens_per_sec": round(effective_tokens_per_sec, 2),
            "validation_loss_trajectory": val_loss_trajectory,
            "per_tier_quic_wire_bytes": per_tier_quic_wire_bytes,
            "live_tc_qdisc_verified": qdisc_evidence,
            "fail_fast_recovery_sec": round(fail_fast_recovery_sec, 4),
            "audit_latency_ms": round(audit_latency_ms, 2),
            "scenarios": {
                "A_heterogeneous_dylu_over_netem": {
                    "passed": scen_a_passed,
                    "rounds_completed": 3,
                    "monotonic_loss_decrease": monotonic_loss_decrease,
                    "validation_loss_trajectory": val_loss_trajectory,
                    "total_tokens_processed": scen_a_total_tokens,
                    "steps_by_tier1_worker": scen_a_steps_by_worker,
                    "raft_verified_commit_acks": scen_a_verified_manifests,
                    "tier1_quic_gossip_bytes": tier1_gossip_bytes,
                    "tier2_quic_pipeline_bytes": tier2_pipeline_bytes,
                    "tier3_quic_gossip_bytes": tier3_gossip_bytes,
                },
                "B_zombie_lease_sigstop_sigcont": {
                    "passed": scen_b_passed,
                    "target": "tier1-pc-2",
                    "frozen_shard_id": frozen_shard_id,
                    "stale_token_rejected": int(reject_ev["fencing_token"]),
                    "reclaimed_highest_token": reclaimed_token,
                    "reclaimer_service": peer_to_svc.get(reclaimer_peer, reclaimer_peer),
                    "excluded_from_signed_manifest": not stale_in_manifest,
                },
                "C_tier2_mid_round_kill_and_spillover": {
                    "passed": scen_c_passed,
                    "target": "tier2-pc-3",
                    "victim_stage_index": victim_stage,
                    "corroborating_neighbor_stages": accepted_fault_reporters,
                    "score_before": score_before_c,
                    "score_after": score_after_c,
                    "score_delta": score_delta_c,
                    "fail_fast_recovery_sec": round(fail_fast_recovery_sec, 4),
                    "surviving_tier2_spillover_tasks": spillover_tasks_by_svc,
                },
                "D_regional_asn_sybil": {
                    "passed": scen_d_passed,
                    "shared_asn": 64999,
                    "sybil_peers_tested": len(sybil_peer_ids),
                    "tier2_pipelines_formed": sybil_pipelines_formed,
                    "fallback_tiers": sybil_tiers,
                },
                "E_byzantine_multikrum_and_replay_eviction": {
                    "passed": scen_e_passed,
                    "loud_outlier_clipped_by_tier1_workers": r7_clipped_workers,
                    "round7_mean_val_loss": round(r7_mean_loss, 6),
                    "stealth_tampered_step_bisected": int(audit_ev["divergent_step_index"]),
                    "audit_latency_ms": round(audit_latency_ms, 2),
                    "transparency_log_eviction_leaf": eviction_leaf_idx,
                    "banned_from_round8_vrf_roster": byz_stealth_pid not in r8_peer_ids,
                },
                "F_live_container_split_view_halt": {
                    "passed": scen_f_passed,
                    "halted_python_workers": halted_workers,
                    "emergency_checkpoints_verified": emergency_ckpts_verified,
                    "expected_exit_code": EQUIVOCATION_EXIT_CODE,
                    "detection_latency_ms": round(split_detect_ms, 2),
                },
            },
        }
        report_path = ROOT / "sim" / "reports" / "chaos_docker_report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("\n=== Phase 9 Live Docker Chaos Benchmark Report ===")
        print(json.dumps(report, indent=2, sort_keys=True))
    finally:
        for c in extra_clients:
            try:
                c.close()
            except Exception:
                pass
        if inspector is not None:
            try:
                inspector.close()
            except Exception:
                pass
        _compose("down", "-v", "--remove-orphans", check=False)
