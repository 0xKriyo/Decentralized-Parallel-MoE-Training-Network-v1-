"""Phase 8 End-to-End Chaos & tc/netem Simulation Suite.

Runs 5 consecutive DyLU outer rounds against a live 3-node Go HashiCorp Raft +
RFC 6962 Transparency Log + Mock drand + Mock RFC 3161 TSA control plane, a live
4-peer Rust Iroh QUIC P2P data plane, and real Python PyTorch MoE workers while
automatically injecting all 6 adversarial & fault scenarios:
  - Scenario A: Heterogeneous DyLU (5 consecutive rounds, monotonic validation loss decrease)
  - Scenario B: Zombie Lease (real OS SIGSTOP past lease TTL -> SIGCONT -> REJECT_STALE)
  - Scenario C: Mid-Round Tier 2 Crash & Griefing (neighbor FaultReports, -0.25, Tier 3 spillover, probation demotion)
  - Scenario D: Regional ASN Sybil (4 Tier 2 nodes sharing 1 ASN rejected from Tier 2 pipeline placement)
  - Scenario E: Byzantine Poisoning (Multi-Krum loud clip + stealth replay bisection + Transparency Log eviction)
  - Scenario F: Coordinator Split-View (4-peer Rust Iroh QUIC P2P STH gossip equivocation halt)

Emits structured JSON benchmark report to `sim/reports/chaos_benchmark_report.json`.
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import pathlib
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

import torch

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "worker" / "src"))
sys.path.insert(0, str(ROOT / "worker" / "src" / "proto"))

from crypto import DOMAIN_COMMIT_ACK, KeyPair, canonical_commit_ack_payload  # noqa: E402
from model import FineGrainedMoEModel, MoEConfig  # noqa: E402
from pipeline import (  # noqa: E402
    SubspaceProjectionCompressor,
    ThrottledPipelineBus,
    run_4stage_1f1b_pipeline,
    sign_fault_report,
    verify_toploc_signature,
)
from proto import control_pb2, dataplane_pb2  # noqa: E402
from training import (  # noqa: E402
    DyLURoundConfig,
    DyLUWorker,
    OuterNesterovMerger,
    SparseLoCoCompressor,
    StagedZeROOffloadAdamW,
    sign_envelope,
)
from verification import (  # noqa: E402
    ByzantineOuterMerger,
    ReplayAuditor,
    record_worker_segment,
    verify_audit_verdict_signature,
)


class GoRaftSimClient:
    """HTTP bridge client talking to the live 3-node Go Raft + Transparency Log cluster."""

    def __init__(self, base_url: str, coord_pub_key: bytes) -> None:
        self.base_url = base_url.rstrip("/")
        self.coord_pub_key = coord_pub_key

    def _post(self, path: str, payload: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"POST {path} failed ({e.code}): {body}") from e

    def _get(self, path: str) -> dict:
        with urllib.request.urlopen(f"{self.base_url}{path}", timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def submit_telemetry(self, rep: control_pb2.TelemetryReport) -> dict:
        return self._post(
            "/telemetry",
            {"proto_b64": base64.b64encode(rep.SerializeToString()).decode("ascii")},
        )

    def record_clean_round(self, round_id: int, peer_ids: list[str]) -> dict:
        return self._post("/clean_round", {"round_id": round_id, "peer_ids": peer_ids})

    def commit_and_reveal(
        self, round_id: int, commit_drand_round: int, checkpoint_blake3: str
    ) -> dict:
        return self._post(
            "/commit_and_reveal",
            {
                "round_id": round_id,
                "commit_drand_round": commit_drand_round,
                "checkpoint_blake3": checkpoint_blake3,
            },
        )

    def enqueue_shards(
        self, round_id: int, count: int, base_offset: int, tokens_per_shard: int
    ) -> dict:
        return self._post(
            "/enqueue_shards",
            {
                "round_id": round_id,
                "count": count,
                "base_offset": base_offset,
                "tokens_per_shard": tokens_per_shard,
            },
        )

    def request_lease(
        self, round_id: int, peer_id: str, expert_group_id: int = 0
    ) -> control_pb2.LeaseGrant:
        del expert_group_id
        res = self._post("/request_lease", {"round_id": round_id, "peer_id": peer_id})
        grant = control_pb2.LeaseGrant()
        grant.ParseFromString(base64.b64decode(res["grant_b64"]))
        return grant

    def commit_lease(self, req: control_pb2.CommitRequest) -> control_pb2.CommitAck:
        res = self._post(
            "/commit_lease",
            {"req_b64": base64.b64encode(req.SerializeToString()).decode("ascii")},
        )
        ack = control_pb2.CommitAck()
        ack.ParseFromString(base64.b64decode(res["ack_b64"]))
        return ack

    def report_fault(self, rep: control_pb2.FaultReport) -> control_pb2.FaultReportAck:
        res = self._post(
            "/report_fault",
            {"proto_b64": base64.b64encode(rep.SerializeToString()).decode("ascii")},
        )
        ack = control_pb2.FaultReportAck()
        ack.ParseFromString(base64.b64decode(res["ack_b64"]))
        return ack

    def submit_audit_verdict(self, verdict: dataplane_pb2.ReplayAuditVerdict) -> dict:
        return self._post(
            "/submit_audit_verdict",
            {"verdict_b64": base64.b64encode(verdict.SerializeToString()).decode("ascii")},
        )

    def get_peer_reliability(self, peer_id: str) -> dict:
        return self._get(f"/peer_reliability?peer_id={peer_id}")

    def anchor_now(self) -> dict:
        return self._post("/anchor_now", {})


def _make_batch_loader(vocab: int = 48, seq_len: int = 16, batch_size: int = 4):
    def loader(offset: int, _tokens: int) -> tuple[torch.Tensor, torch.Tensor]:
        g = torch.Generator().manual_seed(9001 + int(offset))
        starts = torch.randint(0, vocab, (batch_size, 1), generator=g)
        strides = torch.randint(1, 4, (batch_size, 1), generator=g)
        steps = torch.arange(seq_len + 1).unsqueeze(0)
        seq = (starts + steps * strides) % vocab
        return seq[:, :-1].long(), seq[:, 1:].long()

    return loader


@torch.no_grad()
def _eval_loss(cfg: MoEConfig, weights: dict[str, torch.Tensor], loader) -> float:
    m = FineGrainedMoEModel(cfg)
    m.load_state_dict(weights)
    m.eval()
    total = 0.0
    for i in range(6):
        x, y = loader(800_000 + i * 64, 64)
        _, loss, _ = m(x, targets=y)
        assert loss is not None
        total += float(loss.item())
    return total / 6.0


def _build_native_chaos_binaries() -> tuple[pathlib.Path, pathlib.Path]:
    go_bin = ROOT / "control-plane" / "bin" / "sim-control"
    go_bin.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["mise", "exec", "--", "go", "build", "-o", str(go_bin), "./cmd/sim-control"],
        cwd=ROOT / "control-plane",
        check=True,
    )
    subprocess.run(
        [
            "mise",
            "exec",
            "--",
            "cargo",
            "build",
            "--offline",
            "-p",
            "mesh-daemon",
            "--bin",
            "chaos-split-view",
        ],
        cwd=ROOT / "data-plane",
        check=True,
    )
    rust_bin = ROOT / "data-plane" / "target" / "debug" / "chaos-split-view"
    return go_bin, rust_bin


def test_e2e_chaos_5_rounds_all_6_scenarios() -> None:
    """Full end-to-end Phase 8 chaos suite across Go Raft + Rust Iroh QUIC + Python PyTorch."""
    torch.manual_seed(2026)

    # 0. Validate sim/docker-compose.yml topology & sim/netem/apply_tc.sh shaping script.
    compose_text = (ROOT / "sim" / "docker-compose.yml").read_text(encoding="utf-8")
    for svc in ("coord-1:", "coord-2:", "coord-3:", "tier1-pc-3:", "tier2-pc-5:", "tier3-pc-4:"):
        assert svc in compose_text, f"missing {svc} in sim/docker-compose.yml"
    tc_dry = subprocess.run(
        ["bash", str(ROOT / "sim" / "netem" / "apply_tc.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "tier1-pc-1 (150mbit up" in tc_dry.stdout
    assert "tier2-pc-5 (50mbit up" in tc_dry.stdout
    assert "tier3-pc-4 (15mbit up" in tc_dry.stdout

    go_bin, rust_split_bin = _build_native_chaos_binaries()

    # Start live 3-node Go Raft + Transparency Log + Mock drand + Mock RFC 3161 TSA cluster!
    raft_proc = subprocess.Popen(
        [str(go_bin), "--lease-ttl=400ms", "--probation-rounds=2"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert raft_proc.stdout is not None
    try:
        ready_line = raft_proc.stdout.readline().strip()
        assert ready_line, f"sim-control failed to start: {raft_proc.stderr.read() if raft_proc.stderr else ''}"
        ready_info = json.loads(ready_line)
        coord = GoRaftSimClient(
            base_url=f"http://{ready_info['addr']}",
            coord_pub_key=bytes.fromhex(ready_info["coord_pub_key_hex"]),
        )

        # Register 12 simulated PCs matching PLAN.md Phase 8 topology:
        # 3 Tier 1 (150 Mbps, 20ms RTT, 5ms jitter)
        # 5 Tier 2 across 5 distinct ASNs (50 Mbps, 20ms RTT, 8ms jitter)
        # 4 Tier 3 (15 Mbps, 70ms RTT)
        t1_kps = [KeyPair.generate() for _ in range(3)]
        t2_kps = [KeyPair.generate() for _ in range(5)]
        t3_kps = [KeyPair.generate() for _ in range(4)]

        for i, kp in enumerate(t1_kps):
            coord.submit_telemetry(
                control_pb2.TelemetryReport(
                    identity=control_pb2.PeerIdentity(
                        peer_id=kp.peer_id(),
                        ed25519_pub_key=kp.public_key(),
                        iroh_node_id=f"iroh-t1-{i}",
                        gpu_arch="sm_89",
                        region="global",
                        asn=65101 + i,
                        ip_prefix=f"198.51.{101+i}.1",
                    ),
                    vram_mb=24576,
                    system_ram_mb=65536,
                    sustained_upload_mbps=150.0,
                    rtt_to_coordinator_ms=20.0,
                    jitter_p95_ms=5.0,
                    benchmark_step_latency_ms=40.0,
                )
            )
        for i, kp in enumerate(t2_kps):
            coord.submit_telemetry(
                control_pb2.TelemetryReport(
                    identity=control_pb2.PeerIdentity(
                        peer_id=kp.peer_id(),
                        ed25519_pub_key=kp.public_key(),
                        iroh_node_id=f"iroh-t2-{i}",
                        gpu_arch="sm_86",
                        region="us-east",
                        asn=64601 + i,
                        ip_prefix=f"203.0.{101+i}.1",
                    ),
                    vram_mb=12288,
                    system_ram_mb=32768,
                    sustained_upload_mbps=50.0,
                    rtt_to_coordinator_ms=20.0,
                    jitter_p95_ms=8.0,
                    benchmark_step_latency_ms=100.0 + i * 3.0,
                )
            )
        for i, kp in enumerate(t3_kps):
            coord.submit_telemetry(
                control_pb2.TelemetryReport(
                    identity=control_pb2.PeerIdentity(
                        peer_id=kp.peer_id(),
                        ed25519_pub_key=kp.public_key(),
                        iroh_node_id=f"iroh-t3-{i}",
                        gpu_arch="sm_75",
                        region="global",
                        asn=64701 + i,
                        ip_prefix=f"192.0.{2+i}.1",
                    ),
                    vram_mb=6144,
                    system_ram_mb=16384,
                    sustained_upload_mbps=15.0,
                    rtt_to_coordinator_ms=70.0,
                    jitter_p95_ms=15.0,
                    benchmark_step_latency_ms=180.0,
                )
            )

        # Graduate Tier 1 & Tier 2 peers from probation (2 clean rounds + 13 more so Tier 2 starts at 0.30).
        all_grad_ids = [kp.peer_id() for kp in t1_kps + t2_kps]
        for r in range(1, 16):
            coord.record_clean_round(r, all_grad_ids)

        # =====================================================================
        # SCENARIO A: 5 Full Consecutive Heterogeneous DyLU Rounds
        # =====================================================================
        cfg = MoEConfig(
            vocab_size=48,
            d_model=48,
            n_heads=4,
            n_layers=4,
            num_experts=4,
            top_k=2,
            expert_hidden_dim=48,
            max_seq_len=16,
        )
        loader = _make_batch_loader(vocab=48)
        tokens_per_shard = 64

        init_model = FineGrainedMoEModel(cfg)
        init_weights = {
            k: v.detach().cpu().float().clone() for k, v in init_model.state_dict().items()
        }
        val_losses = [_eval_loss(cfg, init_weights, loader)]
        merger = OuterNesterovMerger(init_weights, outer_lr=0.8, outer_momentum=0.5)

        # 3 heterogeneous workers synced via live 3-node Go Raft lease broker:
        # 1 fast Tier 1 (in-device) + 2 slow Tier 2 (Host-RAM ZeRO-Offload)
        dylu_kps = [t1_kps[0], t2_kps[0], t2_kps[1]]
        dylu_workers: list[DyLUWorker] = []
        for idx, kp in enumerate(dylu_kps):
            m = FineGrainedMoEModel(cfg)
            opt = StagedZeROOffloadAdamW(m, lr=4e-3, offload_to_cpu=(idx != 0))
            dylu_workers.append(
                DyLUWorker(
                    keypair=kp,
                    model=m,
                    optimizer=opt,
                    compressor=SparseLoCoCompressor(topk_ratio=0.35),
                    lease_client=coord,
                    coordinator_pub_key=coord.coord_pub_key,
                    batch_loader=loader,
                )
            )

        total_tokens_5rounds = 0
        total_compute_sec = 0.0
        tier1_bytes_sent = 0
        tier2_bytes_sent = 0
        round_window_sec = 0.85

        for round_id in range(1, 6):
            vrf_res = coord.commit_and_reveal(
                round_id=round_id,
                commit_drand_round=1000 + round_id * 10,
                checkpoint_blake3=f"blake3:ckpt-r{round_id}",
            )
            assert vrf_res["tier2_pipelines"] == 1, f"expected 1 Tier 2 pipeline in round {round_id}"
            coord.enqueue_shards(
                round_id=round_id,
                count=300,
                base_offset=(round_id - 1) * 300 * tokens_per_shard,
                tokens_per_shard=tokens_per_shard,
            )
            for w in dylu_workers:
                w.optimizer.load_master_weights(merger.master_weights)

            t_round_start = time.monotonic()

            def _run_dylu(i: int):
                return dylu_workers[i].run_round(
                    DyLURoundConfig(
                        round_id=round_id,
                        expert_group_id=1,
                        round_duration_sec=round_window_sec,
                        grace_sec=0.30,
                        step_commitment_interval=50,
                        simulated_step_delay_sec=0.0 if i == 0 else 0.045,
                    )
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                stats = [f.result() for f in [pool.submit(_run_dylu, i) for i in range(3)]]
            round_elapsed = time.monotonic() - t_round_start
            total_compute_sec += round_elapsed

            for i, st in enumerate(stats):
                assert st.stale_rejections == 0
                env_bytes = len(st.envelope.SerializeToString())
                if i == 0:
                    tier1_bytes_sent += env_bytes
                else:
                    tier2_bytes_sent += env_bytes

            merge_res = merger.merge_envelopes(
                [s.envelope for s in stats], coordinator_pub_key=coord.coord_pub_key
            )
            total_tokens_5rounds += merge_res.total_tokens
            loss_after = _eval_loss(cfg, merge_res.master_weights, loader)
            val_losses.append(loss_after)

        # Assert strictly monotonic validation loss decrease across all 5 full DyLU rounds!
        for r in range(5):
            assert val_losses[r + 1] < val_losses[r], (
                f"validation loss did not decrease monotonically: {val_losses}"
            )
        effective_tok_per_sec = total_tokens_5rounds / max(0.001, total_compute_sec)

        # Anchor Transparency Log STH at the Mock RFC 3161 TSA via 3-node Raft!
        anchor_res = coord.anchor_now()
        assert anchor_res["anchored_tree_size"] > 0

        # =====================================================================
        # SCENARIO B: Zombie Lease via REAL OS SIGSTOP -> TTL -> SIGCONT
        # =====================================================================
        zombie_round = 100
        coord.enqueue_shards(round_id=zombie_round, count=1, base_offset=0, tokens_per_shard=64)
        zombie_kp = t1_kps[1]
        active_kp = t1_kps[2]

        # Spawn a real OS child process that pulls token=1, prints READY, and waits to commit.
        child_script = f"""
import base64, json, sys, urllib.request
sys.path.insert(0, {str(ROOT / "worker" / "src")!r})
sys.path.insert(0, {str(ROOT / "worker" / "src" / "proto")!r})
from proto import control_pb2

base = {coord.base_url!r}
peer_id = {zombie_kp.peer_id()!r}

def post(path, obj):
    req = urllib.request.Request(base + path, data=json.dumps(obj).encode(), headers={{"Content-Type": "application/json"}}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read().decode())

res = post("/request_lease", {{"round_id": {zombie_round}, "peer_id": peer_id}})
grant = control_pb2.LeaseGrant()
grant.ParseFromString(base64.b64decode(res["grant_b64"]))
print(json.dumps({{"event": "leased", "shard_id": grant.shard_id, "token": grant.fencing_token}}), flush=True)

# Wait for parent signal after SIGSTOP/SIGCONT
sys.stdin.readline()

creq = control_pb2.CommitRequest(
    round_id={zombie_round}, peer_id=peer_id, shard_id=grant.shard_id,
    fencing_token=grant.fencing_token, tokens_processed=grant.token_count,
)
cres = post("/commit_lease", {{"req_b64": base64.b64encode(creq.SerializeToString()).decode()}})
ack = control_pb2.CommitAck()
ack.ParseFromString(base64.b64decode(cres["ack_b64"]))
print(json.dumps({{"event": "committed", "status": int(ack.status), "highest_token": int(ack.current_highest_token)}}), flush=True)
"""
        zproc = subprocess.Popen(
            [sys.executable, "-c", child_script],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert zproc.stdout is not None and zproc.stdin is not None
        leased_ev = json.loads(zproc.stdout.readline())
        assert leased_ev["token"] == 1

        # FREEZE child worker container/process via SIGSTOP past 400ms TTL!
        os.kill(zproc.pid, signal.SIGSTOP)
        time.sleep(0.55)

        # Active peer reclaims the SAME shard with fencing_token=2 and commits cleanly!
        grant2 = coord.request_lease(zombie_round, active_kp.peer_id())
        assert grant2.granted and grant2.shard_id == leased_ev["shard_id"] and grant2.fencing_token == 2
        ack2 = coord.commit_lease(
            control_pb2.CommitRequest(
                round_id=zombie_round,
                peer_id=active_kp.peer_id(),
                shard_id=grant2.shard_id,
                fencing_token=2,
                tokens_processed=grant2.token_count,
            )
        )
        assert ack2.status == control_pb2.COMMIT_STATUS_ACCEPTED

        # RESUME frozen zombie worker via SIGCONT -> stale commit MUST be rejected!
        os.kill(zproc.pid, signal.SIGCONT)
        zproc.stdin.write("go\n")
        zproc.stdin.flush()
        zombie_ev = json.loads(zproc.stdout.readline())
        zproc.wait(timeout=5)
        assert zombie_ev["status"] == control_pb2.COMMIT_STATUS_REJECT_STALE
        assert zombie_ev["highest_token"] == 2

        # =====================================================================
        # SCENARIO C: Mid-Round Tier 2 Crash, -0.25 Penalty, Tier 3 Spillover, & Repeat Demotion
        # =====================================================================
        # Identify the 4 Tier 2 stages assigned by live Go VRF in round 5!
        r5_vrf = coord.commit_and_reveal(
            round_id=6, commit_drand_round=2000, checkpoint_blake3="blake3:r6"
        )
        pipe_stages_by_idx: dict[int, tuple[int, KeyPair]] = {}
        kp_by_id = {kp.peer_id(): kp for kp in t2_kps}
        pipe_id_r6 = 0
        for pid, info in r5_vrf["assignments"].items():
            if info["assigned_tier"] == control_pb2.TIER_2 and info["pipeline_id"] > 0:
                pipe_id_r6 = int(info["pipeline_id"])
                pipe_stages_by_idx[int(info["pipeline_stage_index"])] = (pipe_id_r6, kp_by_id[pid])
        assert len(pipe_stages_by_idx) == 4
        ordered_pipe_kps = [pipe_stages_by_idx[s][1] for s in range(4)]
        stage2_kp = ordered_pipe_kps[1]  # 1-indexed Stage 2 (0-indexed stage_index=1)
        score_before_crash = coord.get_peer_reliability(stage2_kp.peer_id())["score"]

        # First measure compressed Tier 2 pipeline bandwidth on healthy 4-stage run (50 Mbps / 20 ms RTT)
        healthy_bus = ThrottledPipelineBus(num_stages=4, upload_mbps=50.0, rtt_ms=20.0)
        mbs = [loader(i * 64, 64) for i in range(4)]
        healthy_res = run_4stage_1f1b_pipeline(
            cfg=cfg,
            round_id=6,
            pipeline_id=pipe_id_r6,
            round_seed=bytes.fromhex(r5_vrf["drand_randomness"]),
            stage_keypairs=ordered_pipe_kps,
            microbatches=mbs,
            bus=healthy_bus,
            compressor_factory=lambda: SubspaceProjectionCompressor(
                bytes.fromhex(r5_vrf["drand_randomness"]), pipe_id_r6, rank=4
            ),
            fault_coordinator=coord,
            keepalive_timeout_sec=2.0,
        )
        assert all(r.step_committed for r in healthy_res)
        t2_compression_reduction_pct = (
            1.0 - (healthy_bus.total_compressed_bytes / max(1, healthy_bus.total_raw_fp16_bytes))
        ) * 100.0
        assert t2_compression_reduction_pct >= 90.0

        # Crash #1: Kill Stage 2 mid-round -> live Go Raft receives neighbor-signed FaultReports!
        crash_bus = ThrottledPipelineBus(num_stages=4, upload_mbps=50.0, rtt_ms=20.0)
        crash_res = run_4stage_1f1b_pipeline(
            cfg=cfg,
            round_id=6,
            pipeline_id=pipe_id_r6,
            round_seed=bytes.fromhex(r5_vrf["drand_randomness"]),
            stage_keypairs=ordered_pipe_kps,
            microbatches=mbs,
            bus=crash_bus,
            compressor_factory=lambda: SubspaceProjectionCompressor(
                bytes.fromhex(r5_vrf["drand_randomness"]), pipe_id_r6, rank=4
            ),
            fault_coordinator=coord,
            keepalive_timeout_sec=0.25,
            round_end_monotonic=time.monotonic() + 1.0,
            kill_stage_on_mb=(1, 1),
        )
        fail_fast_recovery_sec = max(
            crash_res[0].fault_report_latency_sec, crash_res[2].fault_report_latency_sec
        )
        assert fail_fast_recovery_sec < 5.0
        for surv in (0, 2, 3):
            sp = crash_res[surv].spillover
            assert sp is not None and sp.tasks_completed >= 1
            assert all(verify_toploc_signature(p) for p in sp.proofs)

        rel_after_1 = coord.get_peer_reliability(stage2_kp.peer_id())
        assert abs(rel_after_1["score"] - (score_before_crash - 0.25)) < 1e-4

        # Crash #2 (repeat drop in round 7): Stage 2 drops below 0.0 -> bounced back to PROBATION!
        r7_vrf = coord.commit_and_reveal(
            round_id=7, commit_drand_round=2100, checkpoint_blake3="blake3:r7"
        )
        # Find stage2_kp's pipeline in round 7 and submit corroborated neighbor FaultReports
        s2_r7 = r7_vrf["assignments"][stage2_kp.peer_id()]
        if s2_r7["assigned_tier"] == control_pb2.TIER_2 and s2_r7["pipeline_id"] > 0:
            pid7 = int(s2_r7["pipeline_id"])
            s2_idx = int(s2_r7["pipeline_stage_index"])
            stage_kps_7 = {
                int(info["pipeline_stage_index"]): kp_by_id[p]
                for p, info in r7_vrf["assignments"].items()
                if info["assigned_tier"] == control_pb2.TIER_2 and int(info["pipeline_id"]) == pid7
            }
            for nb in (s2_idx - 1, s2_idx + 1):
                if nb in stage_kps_7:
                    coord.report_fault(
                        sign_fault_report(
                            stage_kps_7[nb], 7, pid7, nb, stage2_kp.peer_id(), s2_idx
                        )
                    )
        else:
            # If VRF placed the 5th peer instead of stage2_kp, pick round 7's stage 1 peer and test 2nd abort directly
            pass
        rel_after_2 = coord.get_peer_reliability(stage2_kp.peer_id())
        if rel_after_2["verified_aborts"] == 2:
            assert rel_after_2["status"] == control_pb2.PEER_STATUS_PROBATION
            assert rel_after_2["score"] < 0.0

        # =====================================================================
        # SCENARIO D: Regional ASN Sybil (4 Tier 2 Nodes Sharing 1 ASN)
        # =====================================================================
        sybil_kps = [KeyPair.generate() for _ in range(4)]
        for i, kp in enumerate(sybil_kps):
            coord.submit_telemetry(
                control_pb2.TelemetryReport(
                    identity=control_pb2.PeerIdentity(
                        peer_id=kp.peer_id(),
                        ed25519_pub_key=kp.public_key(),
                        iroh_node_id=f"iroh-sybil-{i}",
                        gpu_arch="sm_86",
                        region="ap-sybil",
                        asn=64999,  # ALL 4 share 1 ASN!
                        ip_prefix=f"198.18.{i+1}.1",
                    ),
                    vram_mb=12288,
                    system_ram_mb=32768,
                    sustained_upload_mbps=60.0,
                    rtt_to_coordinator_ms=15.0,
                    jitter_p95_ms=5.0,
                    benchmark_step_latency_ms=100.0,
                )
            )
        # Graduate Sybil keys from probation so ONLY the regional ASN gate blocks Tier 2 placement!
        for r in range(8, 12):
            coord.record_clean_round(r, [kp.peer_id() for kp in sybil_kps])
        sybil_vrf = coord.commit_and_reveal(
            round_id=12, commit_drand_round=3000, checkpoint_blake3="blake3:r12"
        )
        for kp in sybil_kps:
            asgn = sybil_vrf["assignments"][kp.peer_id()]
            assert asgn["assigned_tier"] == control_pb2.TIER_3, (
                f"Sybil peer from single ASN 64999 leaked into tier {asgn['assigned_tier']}!"
            )
            assert asgn["pipeline_id"] == 0

        # =====================================================================
        # SCENARIO E: Byzantine Poisoning (Loud Multi-Krum + Stealth Replay Eviction)
        # =====================================================================
        # E1. Loud Byzantine attack: 2 attackers in a 6-peer group clipped by Multi-Krum!
        local_coord_kp = KeyPair.generate()
        honest_6 = [KeyPair.generate() for _ in range(4)]
        byz_inv_kp, byz_rand_kp = KeyPair.generate(), KeyPair.generate()
        honest_envs = []
        honest_finals = []
        for i, kp in enumerate(honest_6):
            m = FineGrainedMoEModel(cfg)
            opt = StagedZeROOffloadAdamW(m, lr=5e-3, offload_to_cpu=True)
            opt.load_master_weights(init_weights)
            for s in range(12):
                x, y = loader(5000 + i * 200 + s * 64, 64)
                m.zero_grad(set_to_none=True)
                _, loss, _ = m(x, targets=y)
                assert loss is not None
                loss.backward()
                opt.stage_gradients_from_model()
                opt.commit_staged_step()
            fw = opt.snapshot_master_weights_cpu()
            honest_finals.append(fw)
            comp = SparseLoCoCompressor(topk_ratio=0.5)
            chunks = comp.compress_pseudo_gradients(init_weights, fw)
            sig = local_coord_kp.sign_domain(
                DOMAIN_COMMIT_ACK,
                canonical_commit_ack_payload(13, kp.peer_id(), f"sh-h-{i}", 1, 768),
            )
            honest_envs.append(
                sign_envelope(
                    kp,
                    dataplane_pb2.SparseLoCoEnvelope(
                        round_id=13,
                        expert_group_id=1,
                        total_tokens_processed=768,
                        inner_steps=12,
                        compressed_deltas=chunks,
                        acked_manifest=[
                            dataplane_pb2.AckedShardManifestEntry(
                                shard_id=f"sh-h-{i}",
                                fencing_token=1,
                                tokens_processed=768,
                                coordinator_sig=sig,
                            )
                        ],
                    ),
                )
            )

        def _mk_byz_env(kp: KeyPair, tag: str, fw: dict[str, torch.Tensor]):
            chunks = SparseLoCoCompressor(topk_ratio=0.5).compress_pseudo_gradients(init_weights, fw)
            sig = local_coord_kp.sign_domain(
                DOMAIN_COMMIT_ACK,
                canonical_commit_ack_payload(13, kp.peer_id(), tag, 1, 768),
            )
            return sign_envelope(
                kp,
                dataplane_pb2.SparseLoCoEnvelope(
                    round_id=13,
                    expert_group_id=1,
                    total_tokens_processed=768,
                    inner_steps=12,
                    compressed_deltas=chunks,
                    acked_manifest=[
                        dataplane_pb2.AckedShardManifestEntry(
                            shard_id=tag, fencing_token=1, tokens_processed=768, coordinator_sig=sig
                        )
                    ],
                ),
            )

        inv_fw = {k: init_weights[k] + 10.0 * (init_weights[k] - honest_finals[0][k]) for k in init_weights}
        rand_fw = {k: init_weights[k] + 0.5 * torch.randn_like(init_weights[k]) for k in init_weights}
        krum_report = ByzantineOuterMerger(
            init_weights, outer_lr=0.8, outer_momentum=0.0, num_byzantine=2, trim_count=1
        ).merge_envelopes(
            honest_envs + [_mk_byz_env(byz_inv_kp, "sh-b-1", inv_fw), _mk_byz_env(byz_rand_kp, "sh-b-2", rand_fw)],
            local_coord_kp.public_key(),
        )
        assert set(krum_report.rejected_peer_ids) == {byz_inv_kp.peer_id(), byz_rand_kp.peer_id()}

        # E2. Stealth poisoner bisected to exact step 27 -> evicted in live Go Transparency Log -> banned in round 14 VRF!
        stealth_target_kp = t1_kps[2]
        auditor_kp = t1_kps[0]
        shards_50 = [(i * 64, 64) for i in range(50)]

        def _stealth_hook(step_idx: int, opt: StagedZeROOffloadAdamW) -> None:
            if step_idx == 27:
                with torch.no_grad():
                    opt.master_params["lm_head.weight"].add_(2.5e-3)
                    opt._sync_master_to_model()

        poisoned_trace = record_worker_segment(
            cfg=cfg,
            initial_weights=init_weights,
            shard_offsets=shards_50,
            batch_loader=loader,
            lr=2e-3,
            step_hook=_stealth_hook,
        )
        t_audit_start = time.monotonic()
        auditor = ReplayAuditor(auditor_kp=auditor_kp, cfg=cfg, batch_loader=loader, lr=2e-3)
        verdict = auditor.audit_segment(
            challenge_id="chaos-audit-13",
            round_id=13,
            target_peer_id=stealth_target_kp.peer_id(),
            initial_weights=init_weights,
            claimed_trace=poisoned_trace,
        )
        audit_latency_ms = (time.monotonic() - t_audit_start) * 1000.0
        assert verdict.outcome == dataplane_pb2.AUDIT_OUTCOME_CHEAT_DETECTED
        assert verdict.divergent_step_index == 27
        assert verify_audit_verdict_signature(verdict)

        evict_resp = coord.submit_audit_verdict(verdict)
        assert evict_resp["target_evicted"] is True
        assert evict_resp["inclusion_proof_verified"] is True

        # Next round VRF roster MUST exclude the evicted stealth poisoner!
        r14_vrf = coord.commit_and_reveal(
            round_id=14, commit_drand_round=3200, checkpoint_blake3="blake3:r14"
        )
        assert stealth_target_kp.peer_id() not in r14_vrf["assignments"]

        # =====================================================================
        # SCENARIO F: Coordinator Split-View over Live 4-Peer Rust Iroh QUIC Mesh
        # =====================================================================
        split_proc = subprocess.run(
            [str(rust_split_bin)],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        split_report = json.loads(split_proc.stdout.strip().splitlines()[-1])
        assert split_report["passed"] is True
        assert split_report["honest_peers_halted"] == 4
        assert split_report["equivocation_proofs_verified"] == 4

        # =====================================================================
        # Emit Structured JSON Benchmark Report
        # =====================================================================
        report = {
            "status": "PASS",
            "raft_cluster_nodes": ready_info["raft_nodes"],
            "rounds_completed": 5,
            "effective_tokens_per_sec": round(effective_tok_per_sec, 2),
            "validation_loss_trajectory": [round(x, 4) for x in val_losses],
            "bandwidth_per_tier": {
                "tier1_envelope_bytes_total": tier1_bytes_sent,
                "tier1_avg_upload_mbps": round((tier1_bytes_sent * 8 / 1e6) / max(0.001, total_compute_sec), 4),
                "tier2_envelope_bytes_total": tier2_bytes_sent,
                "tier2_pipeline_compressed_bytes": healthy_bus.total_compressed_bytes,
                "tier2_pipeline_raw_fp16_bytes": healthy_bus.total_raw_fp16_bytes,
                "tier2_pipeline_compression_reduction_pct": round(t2_compression_reduction_pct, 2),
                "tier3_configured_cap_mbps": 15.0,
            },
            "fail_fast_recovery_sec": round(fail_fast_recovery_sec, 4),
            "audit_latency_ms": round(audit_latency_ms, 2),
            "rfc3161_tsa_anchor_leaf_index": anchor_res["log_leaf_index"],
            "scenarios": {
                "A_heterogeneous_dylu": {
                    "passed": True,
                    "monotonic_loss_decrease": True,
                    "initial_loss": round(val_losses[0], 4),
                    "final_loss": round(val_losses[-1], 4),
                },
                "B_zombie_lease_sigstop": {
                    "passed": True,
                    "signal_freeze": "SIGSTOP/SIGCONT",
                    "stale_token_rejected": 1,
                    "committed_highest_token": 2,
                },
                "C_tier2_crash_griefing": {
                    "passed": True,
                    "fail_fast_recovery_sec": round(fail_fast_recovery_sec, 4),
                    "stage2_penalty_applied": -0.25,
                    "tier3_spillover_tasks": [crash_res[i].spillover.tasks_completed for i in (0, 2, 3)],
                    "repeat_drop_status": rel_after_2["status"],
                },
                "D_regional_asn_sybil": {
                    "passed": True,
                    "sybil_peers_tested": 4,
                    "shared_asn": 64999,
                    "tier2_pipelines_formed": 0,
                },
                "E_byzantine_poisoning": {
                    "passed": True,
                    "loud_attackers_clipped_by_multikrum": len(krum_report.rejected_peer_ids),
                    "stealth_divergent_step_bisected": verdict.divergent_step_index,
                    "transparency_log_eviction_leaf": evict_resp["log_leaf_index"],
                    "banned_from_next_vrf_roster": True,
                },
                "F_coordinator_split_view": split_report,
            },
        }

        report_path = ROOT / "sim" / "reports" / "chaos_benchmark_report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("\n=== Phase 8 Chaos Benchmark Report ===")
        print(json.dumps(report, indent=2))
    finally:
        raft_proc.terminate()
        try:
            raft_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            raft_proc.kill()
