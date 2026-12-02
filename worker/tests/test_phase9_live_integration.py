"""Phase 9 Live 3-Plane Integration Test (Go Raft mTLS + Rust Iroh QUIC UDS + Python Standalone Worker).

Exercises the real standalone `worker/src/agent/entrypoint.py` daemon end-to-end against:
  1. A real 3-node Go HashiCorp Raft + mTLS 1.3 + Ed25519 gRPC Coordinator (`sim-control`)
  2. Two real Rust `mesh-daemon` processes bound to 0600 Unix-domain sockets & Iroh QUIC
  3. Real Python `agent.entrypoint` worker processes verifying:
     - Persistent Ed25519 identity + mTLS 1.3 + per-RPC Ed25519/nonce auth to Go coordinator
     - Telemetry submission + signed heartbeats + independent Commit-Reveal VRF verification
     - Checkpoint PutCheckpoint + P2P SwarmCheckpoint over Rust Iroh QUIC
     - Live Tier 1 DyLU fenced leases -> StagedZeROOffloadAdamW -> SparseLoCo -> GossipDelta -> Multi-Krum
     - Live ReplayAuditChallenge polling -> ReplayAuditor -> SubmitReplayAuditVerdict
     - Live split-view STH injected into Rust `mesh-daemon` -> gossiped over Iroh QUIC ->
       halting live Python `agent.entrypoint` worker via `OnEquivocationAlert` with exit code 86
       and saving an atomic `emergency_equivocation_ckpt.safetensors`!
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
import urllib.request

from agent.runtime import EQUIVOCATION_EXIT_CODE
from crypto import DOMAIN_STH, KeyPair, canonical_sth_payload
from model import load_deterministic_safetensors
from proto import transparency_pb2

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKER_SRC = ROOT / "worker" / "src"
WORKER_PROTO = ROOT / "worker" / "src" / "proto"


def _http_post(base_url: str, path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _mesh_admin_cmd(admin_addr: str, payload: dict) -> dict:
    host, port_s = admin_addr.rsplit(":", 1)
    with socket.create_connection((host, int(port_s)), timeout=5.0) as s:
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.decode("utf-8"))


def _sign_sth(coord_kp: KeyPair, tree_size: int, leaf_seed: bytes, ts_ms: int) -> bytes:
    root_hash = hashlib.sha256(b"\x00" + leaf_seed).digest()
    payload = canonical_sth_payload("dmoe-phase8-chaos", tree_size, root_hash, ts_ms, 9)
    sig = coord_kp.sign_domain(DOMAIN_STH, payload)
    sth = transparency_pb2.SignedTreeHead(
        tree_size=tree_size,
        root_hash=root_hash,
        timestamp_unix_ms=ts_ms,
        raft_term=9,
        coordinator_pub_key=coord_kp.public_key(),
        coordinator_sig=sig,
        cluster_id="dmoe-phase8-chaos",
    )
    return sth.SerializeToString()


def _build_binaries() -> tuple[pathlib.Path, pathlib.Path]:
    go_bin = ROOT / "control-plane" / "bin" / "sim-control"
    go_bin.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["mise", "exec", "--", "go", "build", "-o", str(go_bin), "./cmd/sim-control"],
        cwd=ROOT / "control-plane",
        check=True,
    )
    subprocess.run(
        ["mise", "exec", "--", "cargo", "build", "--offline", "-p", "mesh-daemon", "--bin", "mesh-daemon"],
        cwd=ROOT / "data-plane",
        check=True,
    )
    rust_bin = ROOT / "data-plane" / "target" / "debug" / "mesh-daemon"
    return go_bin, rust_bin


def test_phase9_live_3plane_standalone_worker_dylu_audit_and_equivocation_halt(
    tmp_path: pathlib.Path,
) -> None:
    go_bin, rust_bin = _build_binaries()

    # 1. Start live 3-node Go Raft + mTLS 1.3 gRPC Coordinator!
    raft_proc = subprocess.Popen(
        [str(go_bin), "--lease-ttl=3s", "--probation-rounds=1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    mesh_procs: list[subprocess.Popen[str]] = []
    worker_procs: list[subprocess.Popen[str]] = []

    try:
        assert raft_proc.stdout is not None
        ready = json.loads(raft_proc.stdout.readline().strip())
        http_url = f"http://{ready['addr']}"
        grpc_mtls_addr = ready["grpc_mtls_addr"]
        coord_pub_hex = ready["coord_pub_key_hex"]
        coord_seed_hex = ready["coord_seed_hex"]
        drand_pub_hex = ready["drand_pub_key_hex"]

        # 2. Mint mTLS Ed25519 certs for 2 workers & launch 2 real Rust mesh-daemon processes!
        workers_meta = []
        for idx in range(2):
            kp = KeyPair.generate()
            wdir = tmp_path / f"worker-{idx}"
            wdir.mkdir(parents=True, exist_ok=True)
            seed_file = wdir / "seed.hex"
            seed_file.write_text(kp.seed().hex() + "\n", encoding="utf-8")

            cert_resp = _http_post(http_url, "/issue_worker_cert", {"seed_hex": kp.seed().hex()})
            ca_file = wdir / "ca.pem"
            cert_file = wdir / "client.pem"
            key_file = wdir / "client.key"
            ca_file.write_text(cert_resp["ca_pem"], encoding="utf-8")
            cert_file.write_text(cert_resp["cert_pem"], encoding="utf-8")
            key_file.write_text(cert_resp["key_pem"], encoding="utf-8")

            uds_path = wdir / "mesh.sock"
            ckpt_dir = wdir / "checkpoints"
            mesh_env = {
                **os.environ,
                "DMOE_COORD_PUBKEY_HEX": coord_pub_hex,
                "DMOE_MESH_UDS": str(uds_path),
                "DMOE_MESH_STORAGE": str(wdir / "dag"),
                "DMOE_CHECKPOINT_DIR": str(ckpt_dir),
                "DMOE_SIM_ADMIN_ADDR": "127.0.0.1:0",
                "DMOE_ENABLE_RELAY": "0",
            }
            mp = subprocess.Popen(
                [str(rust_bin)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=mesh_env,
            )
            mesh_procs.append(mp)
            assert mp.stdout is not None
            mesh_ready = json.loads(mp.stdout.readline().strip())
            workers_meta.append(
                {
                    "kp": kp,
                    "dir": wdir,
                    "seed_file": seed_file,
                    "ca_file": ca_file,
                    "cert_file": cert_file,
                    "key_file": key_file,
                    "uds_path": uds_path,
                    "ckpt_dir": ckpt_dir,
                    "mesh_ready": mesh_ready,
                }
            )

        # Connect both Rust mesh-daemon processes over real Iroh QUIC!
        _mesh_admin_cmd(
            workers_meta[0]["mesh_ready"]["admin_addr"],
            {"cmd": "register_peer", "addr": workers_meta[1]["mesh_ready"]["endpoint_addr"]},
        )
        _mesh_admin_cmd(
            workers_meta[1]["mesh_ready"]["admin_addr"],
            {"cmd": "register_peer", "addr": workers_meta[0]["mesh_ready"]["endpoint_addr"]},
        )

        # 3. Launch 2 standalone Python `agent.entrypoint` workers connected to Go (mTLS) + Rust (UDS)!
        py_env = {
            **os.environ,
            "PYTHONPATH": f"{WORKER_SRC}:{WORKER_PROTO}",
        }
        for idx, wm in enumerate(workers_meta):
            wp = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "agent.entrypoint",
                    "--mode",
                    "daemon",
                    "--scratch-dir",
                    str(wm["dir"] / "scratch"),
                    "--checkpoint-dir",
                    str(wm["ckpt_dir"]),
                    "--coordinator-addr",
                    grpc_mtls_addr,
                    "--coordinator-server-name",
                    "localhost",
                    "--coordinator-pub-key-hex",
                    coord_pub_hex,
                    "--mock-drand-pub-key-hex",
                    drand_pub_hex,
                    "--tls-ca",
                    str(wm["ca_file"]),
                    "--tls-cert",
                    str(wm["cert_file"]),
                    "--tls-key",
                    str(wm["key_file"]),
                    "--mesh-uds",
                    str(wm["uds_path"]),
                    "--seed-file",
                    str(wm["seed_file"]),
                    "--iroh-node-id",
                    wm["mesh_ready"]["iroh_id"],
                    "--asn",
                    str(65100 + idx),
                    "--ip-prefix",
                    f"198.51.{100 + idx}.1",
                    "--heartbeat-interval",
                    "0.25",
                    "--round-duration-override",
                    "1.0",
                    "--grace-override",
                    "0.5",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=py_env,
            )
            worker_procs.append(wp)

        # Wait until both live workers have registered telemetry over mTLS gRPC!
        peer_ids = [wm["kp"].peer_id() for wm in workers_meta]
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            ready_count = 0
            for pid in peer_ids:
                try:
                    urllib.request.urlopen(f"{http_url}/peer_reliability?peer_id={pid}", timeout=2).read()
                    ready_count += 1
                except Exception:
                    pass
            if ready_count == 2:
                break
            time.sleep(0.15)
        if ready_count != 2:
            diag = []
            for idx, wp in enumerate(worker_procs):
                wp.terminate()
                out, err = wp.communicate(timeout=3)
                diag.append(f"worker {idx} rc={wp.returncode}\nSTDOUT:\n{out}\nSTDERR:\n{err}")
            raise AssertionError(
                "live Python workers failed to submit mTLS telemetry to Go coordinator:\n"
                + "\n---\n".join(diag)
            )

        # Graduate both workers out of probation (1 clean round), enqueue shards, commit & reveal Round 1!
        _http_post(http_url, "/clean_round", {"round_id": 0, "peer_ids": peer_ids})
        _http_post(http_url, "/enqueue_shards", {"round_id": 1, "count": 20, "base_offset": 0, "tokens_per_shard": 64})
        # Also register an authorized ReplayAuditChallenge for worker 0 to execute over mTLS gRPC!
        _http_post(
            http_url,
            "/register_audit_challenge",
            {
                "challenge_id": "phase9-live-audit-1",
                "round_id": 1,
                "target_peer_id": peer_ids[1],
                "auditor_peer_id": peer_ids[0],
            },
        )
        rev = _http_post(
            http_url,
            "/commit_and_reveal",
            {"round_id": 1, "commit_drand_round": 100, "checkpoint_blake3": "blake3:round1"},
        )
        assert rev["roster_size"] == 2

        # Wait for Round 1 to complete (both workers verify VRF, pull real leases, gossip SparseLoCo, merge, & audit)!
        time.sleep(3.5)
        for idx, wp in enumerate(worker_procs):
            assert wp.poll() is None, f"worker {idx} exited prematurely with rc={wp.returncode}"
            assert (workers_meta[idx]["ckpt_dir"] / "round_1.safetensors").exists(), (
                f"worker {idx} did not sync/seed round_1.safetensors via mesh-daemon!"
            )

        # 4. Now inject a split-view rogue coordinator STH into Rust mesh-daemon 0 -> gossiped to mesh-daemon 1!
        # Both live Python `agent.entrypoint` daemons MUST receive `OnEquivocationAlert`,
        # save `emergency_equivocation_ckpt.safetensors`, and exit cleanly with EQUIVOCATION_EXIT_CODE (86)!
        coord_kp = KeyPair.from_seed(bytes.fromhex(coord_seed_hex))
        sth_a_hex = _sign_sth(coord_kp, 999, b"honest-history", int(time.time() * 1000)).hex()
        sth_b_hex = _sign_sth(coord_kp, 999, b"split-view-fork", int(time.time() * 1000) + 5).hex()

        _mesh_admin_cmd(
            workers_meta[0]["mesh_ready"]["admin_addr"],
            {"cmd": "observe_sth", "sth_hex": sth_a_hex},
        )
        eq_res = _mesh_admin_cmd(
            workers_meta[0]["mesh_ready"]["admin_addr"],
            {"cmd": "observe_sth", "sth_hex": sth_b_hex},
        )
        assert eq_res["equivocation_detected"] is True

        for idx, wp in enumerate(worker_procs):
            try:
                rc = wp.wait(timeout=8.0)
            except subprocess.TimeoutExpired:
                wp.terminate()
                stdout, stderr = wp.communicate(timeout=3)
                raise AssertionError(
                    f"worker {idx} did not exit on equivocation alert!\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
                )
            stdout = wp.stdout.read() if wp.stdout else ""
            stderr = wp.stderr.read() if wp.stderr else ""
            assert rc == EQUIVOCATION_EXIT_CODE, (
                f"worker {idx} expected EQUIVOCATION_EXIT_CODE ({EQUIVOCATION_EXIT_CODE}), got {rc}\n"
                f"stdout:\n{stdout}\nstderr:\n{stderr}"
            )
            assert "Tier 1 round 1 complete:" in stdout, (
                f"worker {idx} did not complete Tier 1 round 1:\n{stdout}"
            )
            assert "gossip_delta error" not in stdout, (
                f"worker {idx} encountered UDS gossip_delta error:\n{stdout}"
            )
            assert "submit_replay_audit_verdict failed" not in stdout, (
                f"worker {idx} failed replay audit verdict submission:\n{stdout}"
            )
            em_ckpt = workers_meta[idx]["dir"] / "scratch" / "emergency_equivocation_ckpt.safetensors"
            assert em_ckpt.exists(), f"worker {idx} did not save emergency equivocation checkpoint!"
            loaded = load_deterministic_safetensors(em_ckpt)
            assert len(loaded) > 0
            print(f"Live 3-plane worker {idx} verified: Round 1 DyLU + gossip + exit_code={rc} + emergency ckpt OK")
    finally:
        for p in worker_procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
        for p in mesh_procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
        if raft_proc.poll() is None:
            raft_proc.terminate()
            try:
                raft_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                raft_proc.kill()
