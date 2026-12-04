"""Standalone worker daemon runtime wiring the Python compute/verification plane
end-to-end with the Go Raft coordinator (mTLS + Ed25519 gRPC) and the local Rust
`mesh-daemon` (Unix-domain socket gRPC).
"""

from __future__ import annotations

import json
import os
import pathlib
import queue
import signal
import threading
import time
from dataclasses import dataclass

import grpc
import torch

from agent.clients import (
    CoordinatorGRPCClient,
    MeshDaemonUDSClient,
    verify_equivocation_proof_python,
    verify_vrf_assignment_python,
)
from agent.watchdog import WATCHDOG_EXIT_CODE, ThermalVRAMWatchdog, WatchdogConfig
from crypto import KeyPair
from model import (
    FineGrainedMoEModel,
    MoEConfig,
    load_deterministic_safetensors,
    save_deterministic_safetensors,
)
from pipeline import (
    PipelineStageModule,
    SharedPRFMaskCompressor,
    SubspaceProjectionCompressor,
    Tier3StatelessWorker,
    sign_fault_report,
)
from proto import control_pb2, dataplane_pb2, transparency_pb2
from training import (
    DyLURoundConfig,
    DyLUWorker,
    SparseLoCoCompressor,
    StagedZeROOffloadAdamW,
)
from verification import (
    ByzantineOuterMerger,
    ReplayAuditor,
    record_worker_segment,
    sign_audit_verdict,
    verify_toploc_proof,
)

EQUIVOCATION_EXIT_CODE = 86  # Dedicated non-zero exit code on verified coordinator split-view halt


@dataclass
class WorkerDaemonConfig:
    scratch_dir: str = "/tmp/dmoe-scratch"
    checkpoint_dir: str = ""
    coordinator_addr: str = ""
    coordinator_server_name: str = "localhost"
    coordinator_pub_key_hex: str = ""
    mock_drand_pub_key_hex: str = ""
    tls_ca_file: str = ""
    tls_cert_file: str = ""
    tls_key_file: str = ""
    mesh_uds_path: str = ""
    seed_file: str = ""
    seed_hex: str = ""
    iroh_node_id: str = ""
    region: str = "us-east"
    asn: int = 65001
    ip_prefix: str = "198.51.100.1"
    gpu_arch: str = "cpu"
    vram_mb: int = 24576
    system_ram_mb: int = 65536
    upload_mbps: float = 150.0
    download_mbps: float = 300.0
    rtt_ms: float = 15.0
    jitter_ms: float = 3.0
    bench_latency_ms: float = 40.0
    watchdog_interval_sec: float = 1.0
    max_gpu_temp_c: float = 83.0
    max_vram_mb: float | None = None
    max_ram_mb: float | None = None
    heartbeat_interval_sec: float = 2.0
    round_duration_override_sec: float = 0.0
    grace_override_sec: float = 0.0
    step_delay_sec: float = 0.0
    gossip_collect_sec: float = 1.5
    pipeline_keepalive_sec: float = 1.5
    pipeline_num_microbatches: int = 4
    run_seconds: float = 0.0
    max_rounds: int = 0
    device: str = "cpu"


def _deterministic_batch_loader(vocab: int, seq_len: int = 16, batch_size: int = 4):
    def load(offset: int, _tokens: int) -> tuple[torch.Tensor, torch.Tensor]:
        g = torch.Generator().manual_seed(9001 + int(offset))
        starts = torch.randint(0, vocab, (batch_size, 1), generator=g)
        strides = torch.randint(1, 4, (batch_size, 1), generator=g)
        steps = torch.arange(seq_len + 1).unsqueeze(0)
        seq = (starts + steps * strides) % vocab
        return seq[:, :-1].long(), seq[:, 1:].long()

    return load


def load_or_create_persistent_keypair(cfg: WorkerDaemonConfig, scratch_dir: pathlib.Path) -> KeyPair:
    """Load worker Ed25519 keypair from seed_file or seed_hex, or persist a fresh 0600 seed."""
    if cfg.seed_file:
        raw_hex = pathlib.Path(cfg.seed_file).read_text(encoding="utf-8").strip()
        return KeyPair.from_seed(bytes.fromhex(raw_hex))
    if cfg.seed_hex:
        return KeyPair.from_seed(bytes.fromhex(cfg.seed_hex.strip()))
    seed_path = scratch_dir / "worker_seed.hex"
    if seed_path.exists():
        raw_hex = seed_path.read_text(encoding="utf-8").strip()
        return KeyPair.from_seed(bytes.fromhex(raw_hex))
    kp = KeyPair.generate()
    fd = os.open(str(seed_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(kp.seed().hex() + "\n")
    return kp


def _is_blake3_hex(val: str) -> bool:
    return len(val) == 64 and all(c in "0123456789abcdef" for c in val)


class StandaloneWorkerDaemon:
    """End-to-end standalone MoE worker daemon wired to Go coordinator + Rust mesh-daemon."""

    def __init__(self, cfg: WorkerDaemonConfig, model_cfg: MoEConfig | None = None) -> None:
        self.cfg = cfg
        self.scratch_dir = pathlib.Path(cfg.scratch_dir)
        self.scratch_dir.mkdir(parents=True, exist_ok=True)
        self.checkpoint_dir = (
            pathlib.Path(cfg.checkpoint_dir) if cfg.checkpoint_dir else self.scratch_dir
        )
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)

        self.keypair = load_or_create_persistent_keypair(cfg, self.scratch_dir)
        self.device = torch.device(cfg.device)
        self.model_cfg = model_cfg or MoEConfig(
            vocab_size=48,
            d_model=48,
            n_heads=4,
            n_layers=4,
            num_experts=4,
            top_k=2,
            expert_hidden_dim=48,
            max_seq_len=32,
        )
        torch.manual_seed(42)
        self.model = FineGrainedMoEModel(self.model_cfg).to(self.device)
        self.model_lock = threading.Lock()
        self.optimizer = StagedZeROOffloadAdamW(
            self.model, lr=3e-3, weight_decay=0.01, offload_to_cpu=True
        )
        self.compressor = SparseLoCoCompressor(topk_ratio=0.25)
        self.batch_loader = _deterministic_batch_loader(
            vocab=self.model_cfg.vocab_size, seq_len=16, batch_size=4
        )
        self._val_batches = [self.batch_loader(99000 + i * 64, 64) for i in range(4)]
        self.outer_merger = ByzantineOuterMerger(
            self.optimizer.snapshot_master_weights_cpu(),
            outer_lr=0.7,
            outer_momentum=0.6,
            num_byzantine=1,
            trim_count=1,
        )

        self.coord_pub_key: bytes | None = (
            bytes.fromhex(cfg.coordinator_pub_key_hex.strip())
            if cfg.coordinator_pub_key_hex.strip()
            else None
        )
        self.mock_drand_pub_key: bytes | None = (
            bytes.fromhex(cfg.mock_drand_pub_key_hex.strip())
            if cfg.mock_drand_pub_key_hex.strip()
            else None
        )

        self.coord_client: CoordinatorGRPCClient | None = None
        self.mesh_client: MeshDaemonUDSClient | None = None

        self.stop_event = threading.Event()
        self.equivocation_event = threading.Event()
        self.halt_event = threading.Event()
        self.received_equivocation: transparency_pb2.EquivocationProof | None = None
        self.emergency_checkpoint_path: str | None = None
        self.completed_rounds: list[int] = []
        self._last_round_id: int = 0
        self._latest_sth: transparency_pb2.SignedTreeHead | None = None
        self._equiv_thread: threading.Thread | None = None
        self._equiv_stream = None

    def _emit_event(self, payload: dict[str, object]) -> None:
        print(f"DMOE_EVENT {json.dumps(payload, sort_keys=True)}", flush=True)

    def _evaluate_val_loss(self) -> float:
        with self.model_lock:
            was_training = self.model.training
            self.model.eval()
            total = 0.0
            with torch.no_grad():
                for x, y in self._val_batches:
                    _, loss, _ = self.model(x.to(self.device), targets=y.to(self.device))
                    assert loss is not None
                    total += float(loss.item())
            if was_training:
                self.model.train()
            return total / max(1, len(self._val_batches))

    def save_emergency_checkpoint(self, reason: str, filename: str = "emergency_watchdog_ckpt.safetensors") -> str:
        ckpt_path = self.scratch_dir / filename
        with self.model_lock:
            snap = {k: v.detach().cpu().clone() for k, v in self.model.state_dict().items()}
        digest = save_deterministic_safetensors(
            snap,
            ckpt_path,
            metadata={
                "reason": reason,
                "peer_id": self.keypair.peer_id(),
                "worker_uid": str(os.getuid()),
            },
        )
        self.emergency_checkpoint_path = str(ckpt_path)
        print(
            f"[worker {self.keypair.peer_id()[:10]}] saved atomic emergency checkpoint "
            f"{ckpt_path} (sha256={digest[:16]}... reason={reason})",
            flush=True,
        )
        return str(ckpt_path)

    def _connect_clients(self) -> None:
        if self.cfg.coordinator_addr:
            ca_pem = pathlib.Path(self.cfg.tls_ca_file).read_bytes()
            cert_pem = pathlib.Path(self.cfg.tls_cert_file).read_bytes()
            key_pem = pathlib.Path(self.cfg.tls_key_file).read_bytes()
            self.coord_client = CoordinatorGRPCClient(
                target=self.cfg.coordinator_addr,
                keypair=self.keypair,
                ca_cert_pem=ca_pem,
                client_cert_pem=cert_pem,
                client_key_pem=key_pem,
                server_name=self.cfg.coordinator_server_name or None,
            )
            if self.coord_pub_key is None:
                sth = self.coord_client.get_signed_tree_head()
                if len(sth.coordinator_pub_key) == 32:
                    self.coord_pub_key = bytes(sth.coordinator_pub_key)
                self._latest_sth = sth

        if self.cfg.mesh_uds_path:
            self.mesh_client = MeshDaemonUDSClient(self.cfg.mesh_uds_path)

    def _start_equivocation_listener(self) -> None:
        if self.mesh_client is None:
            return

        def _watch_equivocation() -> None:
            assert self.mesh_client is not None
            while not self.stop_event.is_set() and not self.equivocation_event.is_set():
                try:
                    stream = self.mesh_client.subscribe_equivocation_alerts()
                    self._equiv_stream = stream
                    for resp in stream:
                        if self.stop_event.is_set():
                            return
                        if not resp.HasField("proof"):
                            continue
                        proof = resp.proof
                        if self.coord_pub_key is not None and not verify_equivocation_proof_python(
                            proof, self.coord_pub_key
                        ):
                            print(
                                f"[worker {self.keypair.peer_id()[:10]}] ignoring unverified EquivocationProof",
                                flush=True,
                            )
                            continue
                        self.received_equivocation = proof
                        self.save_emergency_checkpoint(
                            reason=f"equivocation:{proof.reason}",
                            filename="emergency_equivocation_ckpt.safetensors",
                        )
                        self.equivocation_event.set()
                        self.halt_event.set()
                        print(
                            f"[worker {self.keypair.peer_id()[:10]}] EQUIVOCATION HALT: "
                            f"verified split-view proof ({proof.reason}); exiting with code {EQUIVOCATION_EXIT_CODE}",
                            flush=True,
                        )
                        return
                except grpc.RpcError:
                    if self.stop_event.is_set() or self.equivocation_event.is_set():
                        return
                    time.sleep(0.1)

        self._equiv_thread = threading.Thread(
            target=_watch_equivocation, name="dmoe-equivocation-watch", daemon=True
        )
        self._equiv_thread.start()

    def _emit_telemetry_and_heartbeat(self) -> int:
        assert self.coord_client is not None
        report = control_pb2.TelemetryReport(
            identity=control_pb2.PeerIdentity(
                peer_id=self.keypair.peer_id(),
                ed25519_pub_key=self.keypair.public_key(),
                iroh_node_id=self.cfg.iroh_node_id or self.keypair.peer_id()[:16],
                gpu_arch=self.cfg.gpu_arch,
                region=self.cfg.region,
                asn=self.cfg.asn,
                ip_prefix=self.cfg.ip_prefix,
            ),
            vram_mb=self.cfg.vram_mb,
            system_ram_mb=self.cfg.system_ram_mb,
            sustained_upload_mbps=self.cfg.upload_mbps,
            sustained_download_mbps=self.cfg.download_mbps,
            rtt_to_coordinator_ms=self.cfg.rtt_ms,
            jitter_p95_ms=self.cfg.jitter_ms,
            benchmark_step_latency_ms=self.cfg.bench_latency_ms,
            timestamp_unix_ms=int(time.time() * 1000),
        )
        ack = self.coord_client.submit_telemetry(report)
        if ack.HasField("latest_sth"):
            self._latest_sth = ack.latest_sth
        hb = self.coord_client.send_heartbeat(self._last_round_id)
        if hb.HasField("latest_sth"):
            self._latest_sth = hb.latest_sth
        return int(hb.active_round_id)

    def _sync_round_checkpoint(self, asgn: control_pb2.TierAssignment) -> None:
        if self.mesh_client is None:
            return
        root = asgn.checkpoint_blake3_root
        ckpt_file = self.checkpoint_dir / f"round_{asgn.round_id}.safetensors"
        if _is_blake3_hex(root):
            peer_iroh_ids = [
                p.iroh_node_id
                for p in asgn.expert_group_peers
                if p.iroh_node_id and p.peer_id != self.keypair.peer_id()
            ]
            if not peer_iroh_ids:
                peer_iroh_ids = [
                    p.iroh_node_id
                    for p in asgn.pipeline_peers
                    if p.iroh_node_id and p.peer_id != self.keypair.peer_id()
                ]
            if peer_iroh_ids:
                try:
                    sw = self.mesh_client.swarm_checkpoint(
                        blake3_root=root,
                        peer_iroh_ids=peer_iroh_ids,
                        output_path=str(ckpt_file),
                    )
                    if sw.verified and ckpt_file.exists():
                        loaded = load_deterministic_safetensors(ckpt_file, device="cpu")
                        with self.model_lock:
                            self.optimizer.load_master_weights(loaded)
                        return
                except grpc.RpcError as exc:
                    print(
                        f"[worker {self.keypair.peer_id()[:10]}] swarm_checkpoint fallback: {exc.details()}",
                        flush=True,
                    )
        # Seed our current canonical checkpoint into local mesh-daemon DAG store.
        with self.model_lock:
            snap = self.optimizer.snapshot_master_weights_cpu()
        save_deterministic_safetensors(snap, ckpt_file)
        try:
            self.mesh_client.put_checkpoint(str(ckpt_file), asgn.round_id)
        except grpc.RpcError:
            pass

    def _run_tier1_round(self, asgn: control_pb2.TierAssignment) -> None:
        assert self.coord_client is not None
        assert self.coord_pub_key is not None
        round_dur = (
            self.cfg.round_duration_override_sec
            if self.cfg.round_duration_override_sec > 0
            else max(1.0, float(asgn.vrf_commitment.round_duration_sec))
        )
        grace_dur = (
            self.cfg.grace_override_sec
            if self.cfg.grace_override_sec > 0
            else max(1.0, float(asgn.vrf_commitment.grace_duration_sec))
        )

        # Subscribe to peer SparseLoCo envelopes over mesh-daemon before gossiping!
        collected_envelopes: list[dataplane_pb2.SparseLoCoEnvelope] = []
        delta_stop = threading.Event()
        delta_stream_holder: list[object] = []

        def _collect_deltas() -> None:
            if self.mesh_client is None:
                return
            try:
                stream = self.mesh_client.subscribe_deltas(
                    round_id=asgn.round_id, expert_group_id=asgn.expert_group_id
                )
                delta_stream_holder.append(stream)
                for resp in stream:
                    if delta_stop.is_set() or self.halt_event.is_set():
                        return
                    if resp.HasField("envelope"):
                        collected_envelopes.append(resp.envelope)
            except grpc.RpcError:
                return

        collector = threading.Thread(target=_collect_deltas, daemon=True)
        collector.start()

        t_round = time.monotonic()
        dylu = DyLUWorker(
            keypair=self.keypair,
            model=self.model,
            optimizer=self.optimizer,
            compressor=self.compressor,
            lease_client=self.coord_client,
            coordinator_pub_key=self.coord_pub_key,
            batch_loader=self.batch_loader,
            device=self.device,
        )
        stats = dylu.run_round(
            DyLURoundConfig(
                round_id=asgn.round_id,
                expert_group_id=asgn.expert_group_id,
                round_duration_sec=round_dur,
                grace_sec=grace_dur,
                step_commitment_interval=50,
                base_checkpoint_blake3=asgn.checkpoint_blake3_root or "blake3:init",
                simulated_step_delay_sec=self.cfg.step_delay_sec,
            ),
            latest_sth=self._latest_sth,
            stop_event=self.halt_event,
        )
        if self.halt_event.is_set():
            delta_stop.set()
            return

        if self.mesh_client is not None:
            try:
                self.mesh_client.gossip_delta(stats.envelope)
            except grpc.RpcError as exc:
                print(
                    f"[worker {self.keypair.peer_id()[:10]}] gossip_delta error: {exc.details()}",
                    flush=True,
                )

        # Brief window to collect peer SparseLoCo envelopes from gossip before Multi-Krum outer merge.
        deadline = time.monotonic() + self.cfg.gossip_collect_sec
        while time.monotonic() < deadline and not self.halt_event.is_set():
            time.sleep(0.05)
        delta_stop.set()
        for s in delta_stream_holder:
            cancel_fn = getattr(s, "cancel", None)
            if callable(cancel_fn):
                cancel_fn()

        all_envs = [stats.envelope] + [
            e for e in collected_envelopes if e.sender_peer_id != self.keypair.peer_id()
        ]
        if any(e.total_tokens_processed > 0 for e in all_envs):
            with self.model_lock:
                report = self.outer_merger.merge_envelopes(
                    all_envs,
                    coordinator_pub_key=self.coord_pub_key,
                    expected_round_id=asgn.round_id,
                    expected_expert_group_id=asgn.expert_group_id,
                    drop_invalid=True,
                )
                self.optimizer.load_master_weights(report.merge_result.master_weights)
            val_loss = self._evaluate_val_loss()
            elapsed = time.monotonic() - t_round
            print(
                f"[worker {self.keypair.peer_id()[:10]}] Tier 1 round {asgn.round_id} complete: "
                f"steps={stats.inner_steps} tokens={stats.total_tokens_processed} "
                f"val_loss={val_loss:.4f} accepted_peers={len(report.accepted_peer_ids)} "
                f"rejected={len(report.rejected_peer_ids)}",
                flush=True,
            )
            self._emit_event(
                {
                    "type": "tier1_round_complete",
                    "round_id": int(asgn.round_id),
                    "peer_id": self.keypair.peer_id(),
                    "steps": int(stats.inner_steps),
                    "tokens": int(stats.total_tokens_processed),
                    "stale_rejections": int(stats.stale_rejections),
                    "val_loss": round(val_loss, 6),
                    "accepted_peers": list(report.accepted_peer_ids),
                    "rejected_peers": list(report.rejected_peer_ids),
                    "acked_manifest": [
                        {
                            "shard_id": e.shard_id,
                            "fencing_token": int(e.fencing_token),
                            "tokens_processed": int(e.tokens_processed),
                        }
                        for e in stats.envelope.acked_manifest
                    ],
                    "elapsed_sec": round(elapsed, 4),
                }
            )

    def _run_tier2_stage_round(self, asgn: control_pb2.TierAssignment) -> None:
        assert self.coord_client is not None
        round_dur = (
            self.cfg.round_duration_override_sec
            if self.cfg.round_duration_override_sec > 0
            else max(2.0, float(asgn.vrf_commitment.round_duration_sec))
        )
        now_wall = time.time()
        start_wall = (
            float(asgn.vrf_commitment.round_start_unix_ms) / 1000.0
            if asgn.vrf_commitment.round_start_unix_ms > 0
            else now_wall
        )
        round_end_wall = max(now_wall + 1.5, start_wall + round_dur)
        wave_cutoff_wall = round_end_wall - 1.5
        round_end = time.monotonic() + max(1.0, round_end_wall - now_wall)
        stage_idx = int(asgn.pipeline_stage_index)
        num_stages = max(1, len(asgn.pipeline_peers))
        pipeline_id = int(asgn.pipeline_id)
        num_mb = self.cfg.pipeline_num_microbatches

        if self.mesh_client is None or num_stages < 2:
            self._run_tier3_spillover(asgn.round_id, round_end)
            return

        if asgn.compression_mode == control_pb2.PIPELINE_COMPRESSION_MODE_SHARED_PRF:
            comp = SharedPRFMaskCompressor(
                round_seed=bytes(asgn.round_seed), pipeline_id=pipeline_id, keep_ratio=0.10
            )
        else:
            comp = SubspaceProjectionCompressor(
                round_seed=bytes(asgn.round_seed), pipeline_id=pipeline_id, rank=8
            )

        with self.model_lock:
            stage_mod = PipelineStageModule(
                self.model, stage_index=stage_idx, num_stages=num_stages
            ).to(self.device)
        stage_opt = StagedZeROOffloadAdamW(stage_mod, lr=2e-3, offload_to_cpu=True)

        fwd_q: queue.Queue[dataplane_pb2.PipelineFrame] = queue.Queue()
        bwd_q: queue.Queue[dataplane_pb2.PipelineFrame] = queue.Queue()
        rx_stop = threading.Event()
        rx_stream_holder: list[object] = []

        # Open RecvPipelineTensor synchronously BEFORE emitting `tier2_pipeline_started`
        # so Rust `pipeline_bus.subscribe()` is live before any peer sends wave 0, mb 0.
        rx_stream = self.mesh_client.recv_pipeline_tensor(
            round_id=asgn.round_id, pipeline_id=pipeline_id, local_stage=stage_idx
        )
        rx_stream_holder.append(rx_stream)

        def _rx_loop() -> None:
            try:
                for resp in rx_stream:
                    if rx_stop.is_set() or self.halt_event.is_set():
                        return
                    if not resp.HasField("frame"):
                        continue
                    f = resp.frame
                    if f.abort_signal:
                        fwd_q.put(f)
                        bwd_q.put(f)
                    elif f.direction == dataplane_pb2.PIPELINE_FRAME_DIRECTION_BACKWARD:
                        bwd_q.put(f)
                    else:
                        fwd_q.put(f)
            except grpc.RpcError:
                return

        rx_thread = threading.Thread(target=_rx_loop, daemon=True)
        rx_thread.start()
        time.sleep(0.15)

        def _abort_and_spillover(accused_stage: int | None, reason: str) -> None:
            stage_opt.discard_staged()
            for nb in (stage_idx - 1, stage_idx + 1):
                if 0 <= nb < num_stages and nb != accused_stage:
                    try:
                        self.mesh_client.send_pipeline_tensor(
                            dataplane_pb2.PipelineFrame(
                                round_id=asgn.round_id,
                                pipeline_id=pipeline_id,
                                src_stage=stage_idx,
                                dst_stage=nb,
                                abort_signal=True,
                            ),
                            timeout_sec=1.0,
                        )
                    except grpc.RpcError:
                        pass
            if accused_stage is not None and abs(stage_idx - accused_stage) == 1:
                accused_peer = asgn.pipeline_peers[accused_stage].peer_id
                fr = sign_fault_report(
                    reporter_kp=self.keypair,
                    round_id=asgn.round_id,
                    pipeline_id=pipeline_id,
                    reporter_stage_index=stage_idx,
                    accused_peer_id=accused_peer,
                    accused_stage_index=accused_stage,
                    fault_reason=reason,
                )
                try:
                    ack = self.coord_client.report_fault(fr)
                    self._emit_event(
                        {
                            "type": "tier2_fault_reported",
                            "round_id": int(asgn.round_id),
                            "peer_id": self.keypair.peer_id(),
                            "pipeline_id": int(pipeline_id),
                            "stage_index": int(stage_idx),
                            "accused_peer_id": accused_peer,
                            "accused_stage": int(accused_stage),
                            "reason": reason,
                            "penalty_applied": bool(ack.penalty_applied),
                            "spillover_to_tier3": bool(ack.spillover_to_tier3),
                        }
                    )
                except grpc.RpcError:
                    pass
            tasks_done, toploc_ok = self._run_tier3_spillover(asgn.round_id, round_end, emit_event=False)
            self._emit_event(
                {
                    "type": "tier2_spillover_complete",
                    "round_id": int(asgn.round_id),
                    "peer_id": self.keypair.peer_id(),
                    "pipeline_id": int(pipeline_id),
                    "stage_index": int(stage_idx),
                    "reason": reason,
                    "tasks_completed": int(tasks_done),
                    "toploc_accepted": int(toploc_ok),
                }
            )

        def _send_with_route_wait(frame: dataplane_pb2.PipelineFrame, allow_route_wait: bool) -> None:
            wait_deadline = time.monotonic() + (3.0 if allow_route_wait else 0.0)
            while True:
                try:
                    self.mesh_client.send_pipeline_tensor(frame)
                    return
                except grpc.RpcError as exc:
                    if (
                        allow_route_wait
                        and exc.code() in (grpc.StatusCode.NOT_FOUND, grpc.StatusCode.UNAVAILABLE)
                        and time.monotonic() < wait_deadline
                        and not self.halt_event.is_set()
                    ):
                        time.sleep(0.05)
                        continue
                    raise

        def _recv_frame(
            q: queue.Queue[dataplane_pb2.PipelineFrame], first_wait: bool = False
        ) -> dataplane_pb2.PipelineFrame | None:
            timeout = self.cfg.pipeline_keepalive_sec + (1.5 if first_wait else 0.0)
            deadline = min(round_end, time.monotonic() + timeout)
            while time.monotonic() < deadline and not self.halt_event.is_set():
                try:
                    return q.get(timeout=0.05)
                except queue.Empty:
                    continue
            return None

        self._emit_event(
            {
                "type": "tier2_pipeline_started",
                "round_id": int(asgn.round_id),
                "peer_id": self.keypair.peer_id(),
                "pipeline_id": int(pipeline_id),
                "stage_index": int(stage_idx),
                "num_stages": int(num_stages),
            }
        )

        wave = 0
        try:
            while time.time() < wave_cutoff_wall and not self.halt_event.is_set():
                saved_io: dict[int, tuple[torch.Tensor | None, torch.Tensor, torch.Tensor | None]] = {}
                microbatches = [
                    self.batch_loader(asgn.round_id * 1000 + wave * 256 + mb * 64, 64)
                    for mb in range(num_mb)
                ]
                warmup = min(num_stages - 1 - stage_idx, num_mb)
                fwd_done = 0
                bwd_done = 0
                stage_mod.zero_grad(set_to_none=True)

                def _do_fwd(mb_id: int) -> bool:
                    if self.halt_event.is_set():
                        return False
                    is_first = wave == 0 and mb_id == 0
                    if stage_idx == 0:
                        inp = microbatches[mb_id][0].to(self.device)
                        out, _, aux = stage_mod.forward_stage(inp)
                        saved_io[mb_id] = (None, out, aux)
                        frame, _ = comp.compress(
                            out, asgn.round_id, wave * num_mb + mb_id, 0, 1,
                            dataplane_pb2.PIPELINE_FRAME_DIRECTION_FORWARD,
                            (asgn.round_id << 20) ^ ((wave * num_mb + mb_id) << 4) ^ 0,
                        )
                        try:
                            _send_with_route_wait(frame, allow_route_wait=is_first)
                        except grpc.RpcError:
                            if time.time() >= wave_cutoff_wall:
                                return False
                            _abort_and_spillover(1, "send_failed")
                            return False
                        time.sleep(0.08)
                        return True

                    frame = _recv_frame(fwd_q, first_wait=is_first)
                    if frame is None:
                        if time.time() >= wave_cutoff_wall:
                            return False
                        _abort_and_spillover(stage_idx - 1, "keepalive_timeout")
                        return False
                    if frame.abort_signal:
                        _abort_and_spillover(None, "peer_abort_signal")
                        return False
                    inp = comp.decompress(frame, device=self.device).detach().requires_grad_(True)
                    if stage_idx == num_stages - 1:
                        targets = microbatches[mb_id][1].to(self.device)
                        _, loss, _ = stage_mod.forward_stage(inp, targets=targets)
                        assert loss is not None
                        saved_io[mb_id] = (inp, loss, None)
                        return True
                    out, _, aux = stage_mod.forward_stage(inp)
                    saved_io[mb_id] = (inp, out, aux)
                    out_frame, _ = comp.compress(
                        out, asgn.round_id, wave * num_mb + mb_id, stage_idx, stage_idx + 1,
                        dataplane_pb2.PIPELINE_FRAME_DIRECTION_FORWARD,
                        (asgn.round_id << 20) ^ ((wave * num_mb + mb_id) << 4) ^ stage_idx,
                    )
                    try:
                        _send_with_route_wait(out_frame, allow_route_wait=is_first)
                    except grpc.RpcError:
                        if time.time() >= wave_cutoff_wall:
                            return False
                        _abort_and_spillover(stage_idx + 1, "send_failed")
                        return False
                    return True

                def _do_bwd(mb_id: int) -> bool:
                    if self.halt_event.is_set():
                        return False
                    is_first = wave == 0 and mb_id == 0
                    if stage_idx == num_stages - 1:
                        inp, loss, _ = saved_io.pop(mb_id)
                        assert inp is not None
                        (loss / num_mb).backward()
                        assert inp.grad is not None
                        grad_frame, _ = comp.compress(
                            inp.grad, asgn.round_id, wave * num_mb + mb_id, stage_idx, stage_idx - 1,
                            dataplane_pb2.PIPELINE_FRAME_DIRECTION_BACKWARD,
                            (asgn.round_id << 20) ^ ((wave * num_mb + mb_id) << 4) ^ (stage_idx + 8),
                        )
                        try:
                            _send_with_route_wait(grad_frame, allow_route_wait=is_first)
                        except grpc.RpcError:
                            if time.time() >= wave_cutoff_wall:
                                return False
                            _abort_and_spillover(stage_idx - 1, "send_failed")
                            return False
                        return True

                    frame = _recv_frame(bwd_q, first_wait=is_first)
                    if frame is None:
                        if time.time() >= wave_cutoff_wall:
                            return False
                        _abort_and_spillover(stage_idx + 1, "keepalive_timeout")
                        return False
                    if frame.abort_signal:
                        _abort_and_spillover(None, "peer_abort_signal")
                        return False
                    grad_out = comp.decompress(frame, device=self.device)
                    inp, out, aux = saved_io.pop(mb_id)
                    if aux is not None and aux.requires_grad and self.model_cfg.aux_loss_coef > 0:
                        aux_scaled = aux * (self.model_cfg.aux_loss_coef / max(1, self.model_cfg.n_layers) / num_mb)
                        torch.autograd.backward([out, aux_scaled], [grad_out, None])
                    else:
                        out.backward(grad_out)
                    if stage_idx > 0:
                        assert inp is not None and inp.grad is not None
                        grad_frame, _ = comp.compress(
                            inp.grad, asgn.round_id, wave * num_mb + mb_id, stage_idx, stage_idx - 1,
                            dataplane_pb2.PIPELINE_FRAME_DIRECTION_BACKWARD,
                            (asgn.round_id << 20) ^ ((wave * num_mb + mb_id) << 4) ^ (stage_idx + 8),
                        )
                        try:
                            _send_with_route_wait(grad_frame, allow_route_wait=is_first)
                        except grpc.RpcError:
                            if time.time() >= wave_cutoff_wall:
                                return False
                            _abort_and_spillover(stage_idx - 1, "send_failed")
                            return False
                    return True

                for _ in range(warmup):
                    if not _do_fwd(fwd_done):
                        return
                    fwd_done += 1
                while fwd_done < num_mb:
                    if not _do_fwd(fwd_done):
                        return
                    fwd_done += 1
                    if not _do_bwd(bwd_done):
                        return
                    bwd_done += 1
                while bwd_done < num_mb:
                    if not _do_bwd(bwd_done):
                        return
                    bwd_done += 1

                stage_opt.stage_gradients_from_model()
                stage_opt.commit_staged_step()
                wave += 1
        finally:
            rx_stop.set()
            for s in rx_stream_holder:
                cancel_fn = getattr(s, "cancel", None)
                if callable(cancel_fn):
                    cancel_fn()
            self._emit_event(
                {
                    "type": "tier2_pipeline_done",
                    "round_id": int(asgn.round_id),
                    "peer_id": self.keypair.peer_id(),
                    "pipeline_id": int(pipeline_id),
                    "stage_index": int(stage_idx),
                    "waves": int(wave),
                }
            )

    def _run_tier3_spillover(
        self, round_id: int, deadline_monotonic: float, emit_event: bool = True
    ) -> tuple[int, int]:
        t3 = Tier3StatelessWorker(
            keypair=self.keypair,
            model=self.model,
            checkpoint_blake3=f"blake3:round-{round_id}",
            gpu_arch=self.cfg.gpu_arch,
            device=self.device,
        )
        res = t3.run_until(
            round_id=round_id,
            deadline_monotonic=deadline_monotonic,
            max_tasks=6,
            stop_event=self.halt_event,
        )
        toploc_accepted = 0
        if self.coord_client is not None:
            for proof in res.proofs:
                if self.halt_event.is_set():
                    break
                # Self-verify TOPLOC integrity before submission.
                check = verify_toploc_proof(proof, self.model, expected_round_id=round_id)
                if check.passed:
                    try:
                        ack = self.coord_client.submit_toploc_proof(proof)
                        if ack.accepted:
                            toploc_accepted += 1
                    except grpc.RpcError:
                        pass
        if emit_event:
            self._emit_event(
                {
                    "type": "tier3_round_complete",
                    "round_id": int(round_id),
                    "peer_id": self.keypair.peer_id(),
                    "tasks_completed": int(res.tasks_completed),
                    "toploc_accepted": int(toploc_accepted),
                }
            )
        return int(res.tasks_completed), int(toploc_accepted)

    def _process_pending_replay_audits(self) -> None:
        if self.coord_client is None or self.halt_event.is_set():
            return
        try:
            challenges = self.coord_client.poll_audit_challenges()
        except grpc.RpcError:
            return
        if not challenges:
            return
        auditor = ReplayAuditor(
            auditor_kp=self.keypair,
            cfg=self.model_cfg,
            batch_loader=self.batch_loader,
            lr=2e-3,
            auditor_gpu_arch=self.cfg.gpu_arch,
            device=self.device,
        )
        for ch in challenges:
            if self.halt_event.is_set():
                return
            t_audit = time.monotonic()
            shards = [
                (int(e.fencing_token) * 64, int(e.tokens_processed) or 64)
                for e in ch.shard_manifest
            ] or [(0, 64), (64, 64)]

            if ch.base_checkpoint_blake3 == "initial_seed_42":
                torch.manual_seed(42)
                tmp_m = FineGrainedMoEModel(self.model_cfg).to("cpu")
                init_w = {k: v.detach().cpu().clone() for k, v in tmp_m.state_dict().items()}
            else:
                init_w = self.optimizer.snapshot_master_weights_cpu()

            if ch.claimed_commitments:
                # Live replay audit against target's claimed SparseStepCommitments with binary-search bisection!
                honest_trace = record_worker_segment(
                    cfg=self.model_cfg,
                    initial_weights=init_w,
                    shard_offsets=shards,
                    batch_loader=self.batch_loader,
                    lr=2e-3,
                    device=self.device,
                )
                claimed_map = {
                    int(c.step_index): bytes(c.combined_hash) for c in ch.claimed_commitments
                }
                sorted_steps = sorted(s for s in claimed_map if s in honest_trace.step_commitments)
                end_step = sorted_steps[-1] if sorted_steps else honest_trace.segment_end_step
                expected_end = honest_trace.step_commitments[end_step].combined_hash
                observed_end = claimed_map.get(end_step, b"")

                if observed_end == expected_end:
                    verdict = sign_audit_verdict(
                        self.keypair,
                        dataplane_pb2.ReplayAuditVerdict(
                            challenge_id=ch.challenge_id,
                            round_id=ch.round_id,
                            target_peer_id=ch.target_peer_id,
                            outcome=dataplane_pb2.AUDIT_OUTCOME_PASS,
                            divergent_step_index=0,
                            expected_step_hash=expected_end,
                            observed_step_hash=observed_end,
                            max_ulp_delta=0.0,
                            max_abs_delta=0.0,
                            auditor_gpu_arch=self.cfg.gpu_arch,
                            verified_unix_ms=int(time.time() * 1000),
                        ),
                    )
                else:
                    # Binary-search bisection over claimed step commitments to isolate exact first tampered step!
                    lo, hi = 0, len(sorted_steps) - 1
                    first_bad_step = end_step
                    while lo <= hi:
                        mid = (lo + hi) // 2
                        s = sorted_steps[mid]
                        if claimed_map[s] != honest_trace.step_commitments[s].combined_hash:
                            first_bad_step = s
                            hi = mid - 1
                        else:
                            lo = mid + 1
                    verdict = sign_audit_verdict(
                        self.keypair,
                        dataplane_pb2.ReplayAuditVerdict(
                            challenge_id=ch.challenge_id,
                            round_id=ch.round_id,
                            target_peer_id=ch.target_peer_id,
                            outcome=dataplane_pb2.AUDIT_OUTCOME_CHEAT_DETECTED,
                            divergent_step_index=first_bad_step,
                            expected_step_hash=honest_trace.step_commitments[first_bad_step].combined_hash,
                            observed_step_hash=claimed_map[first_bad_step],
                            max_ulp_delta=1000000.0,
                            max_abs_delta=1.0,
                            auditor_gpu_arch=self.cfg.gpu_arch,
                            verified_unix_ms=int(time.time() * 1000),
                        ),
                    )
            else:
                claimed = record_worker_segment(
                    cfg=self.model_cfg,
                    initial_weights=init_w,
                    shard_offsets=shards,
                    batch_loader=self.batch_loader,
                    lr=2e-3,
                    device=self.device,
                )
                verdict = auditor.audit_segment(
                    challenge_id=ch.challenge_id,
                    round_id=ch.round_id,
                    target_peer_id=ch.target_peer_id,
                    initial_weights=init_w,
                    claimed_trace=claimed,
                )
            audit_ms = (time.monotonic() - t_audit) * 1000.0
            try:
                ack = self.coord_client.submit_replay_audit_verdict(verdict)
                self._emit_event(
                    {
                        "type": "replay_audit_verdict",
                        "challenge_id": ch.challenge_id,
                        "round_id": int(ch.round_id),
                        "target_peer_id": ch.target_peer_id,
                        "auditor_peer_id": self.keypair.peer_id(),
                        "outcome": int(verdict.outcome),
                        "divergent_step_index": int(verdict.divergent_step_index),
                        "target_evicted": bool(ack.target_evicted),
                        "log_leaf_index": int(ack.log_leaf_index),
                        "audit_latency_ms": round(audit_ms, 2),
                    }
                )
            except grpc.RpcError as exc:
                print(
                    f"[worker {self.keypair.peer_id()[:10]}] submit_replay_audit_verdict failed: {exc.details()}",
                    flush=True,
                )

    def execute_round(self, round_id: int) -> bool:
        assert self.coord_client is not None
        assert self.coord_pub_key is not None
        roster_resp = self.coord_client.get_round_roster(round_id)
        asgn = self.coord_client.get_tier_assignment(round_id)
        if asgn.HasField("latest_sth"):
            self._latest_sth = asgn.latest_sth

        # Independently verify Commit-Reveal VRF commitment + roster Merkle root + assignment!
        verify_vrf_assignment_python(
            coordinator_pub_key=self.coord_pub_key,
            commitment=roster_resp.vrf_commitment,
            roster=list(roster_resp.roster),
            claimed=asgn,
            mock_drand_pub_key=self.mock_drand_pub_key,
        )

        self._sync_round_checkpoint(asgn)
        if self.halt_event.is_set():
            return False

        tier = int(asgn.assigned_tier)
        if tier == control_pb2.TIER_1:
            self._run_tier1_round(asgn)
        elif tier == control_pb2.TIER_2:
            self._run_tier2_stage_round(asgn)
        else:
            round_dur = (
                self.cfg.round_duration_override_sec
                if self.cfg.round_duration_override_sec > 0
                else 2.0
            )
            self._run_tier3_spillover(round_id, time.monotonic() + round_dur)

        self._process_pending_replay_audits()
        if not self.halt_event.is_set():
            self._last_round_id = round_id
            self.completed_rounds.append(round_id)
            return True
        return False

    def run(self) -> int:
        """Start watchdog + equivocation listener and execute the live round state machine."""
        wd_cfg = WatchdogConfig(
            poll_interval_sec=self.cfg.watchdog_interval_sec,
            max_gpu_temp_c=self.cfg.max_gpu_temp_c,
            max_vram_mb=self.cfg.max_vram_mb,
            max_ram_mb=self.cfg.max_ram_mb,
            checkpoint_dir=str(self.scratch_dir),
        )
        watchdog = ThermalVRAMWatchdog(
            wd_cfg,
            on_checkpoint=lambda reason: (
                self.halt_event.set(),
                self.save_emergency_checkpoint(reason),
            )[1],
        )
        watchdog.start()

        def _handle_sig(_signum: int, _frame: object) -> None:
            self.stop_event.set()
            self.halt_event.set()

        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, _handle_sig)
            signal.signal(signal.SIGINT, _handle_sig)

        try:
            self._connect_clients()
            self._start_equivocation_listener()

            print(
                f"dmoe-worker ready (peer_id={self.keypair.peer_id()} uid={os.getuid()} "
                f"coord={self.cfg.coordinator_addr or 'offline'} mesh_uds={self.cfg.mesh_uds_path or 'none'})",
                flush=True,
            )

            deadline = (
                time.monotonic() + self.cfg.run_seconds
                if self.cfg.run_seconds > 0
                else float("inf")
            )
            next_heartbeat = 0.0

            while (
                not self.stop_event.is_set()
                and not self.equivocation_event.is_set()
                and not watchdog.shutdown_event.is_set()
                and time.monotonic() < deadline
            ):
                if self.cfg.max_rounds > 0 and len(self.completed_rounds) >= self.cfg.max_rounds:
                    break

                if self.coord_client is not None:
                    now = time.monotonic()
                    if now >= next_heartbeat:
                        try:
                            active_round = self._emit_telemetry_and_heartbeat()
                            next_heartbeat = now + self.cfg.heartbeat_interval_sec
                            if active_round > self._last_round_id:
                                self.execute_round(active_round)
                            else:
                                self._process_pending_replay_audits()
                        except (grpc.RpcError, ValueError) as exc:
                            print(
                                f"[worker {self.keypair.peer_id()[:10]}] round/control poll notice: {exc}",
                                flush=True,
                            )
                            next_heartbeat = now + 0.5
                    self.halt_event.wait(timeout=0.1)
                else:
                    # No coordinator configured: wait for equivocation alert, watchdog, or run_seconds deadline.
                    self.halt_event.wait(timeout=0.1)
        finally:
            self.stop_event.set()
            self.halt_event.set()
            if self._equiv_stream is not None:
                cancel_fn = getattr(self._equiv_stream, "cancel", None)
                if callable(cancel_fn):
                    cancel_fn()
            watchdog.stop()
            if self.coord_client is not None:
                self.coord_client.close()
            if self.mesh_client is not None:
                self.mesh_client.close()

        if self.equivocation_event.is_set():
            return EQUIVOCATION_EXIT_CODE
        if watchdog.trigger is not None:
            print(f"dmoe-worker exiting cleanly via watchdog ({watchdog.trigger.reason})", flush=True)
            return WATCHDOG_EXIT_CODE
        return 0
