"""Tier 2 4-stage compressed pipeline runtime with 1F1B micro-batch scheduling,
keepalive timeout detection, neighbor-signed FaultReport emission (byte-compatible
with Go control-plane/internal/reliability), and instant Tier 3 survivor spillover.
"""

from __future__ import annotations

import queue
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol

import torch
import torch.nn as nn
import torch.nn.functional as F

from crypto import DOMAIN_FAULT_REPORT, KeyPair, verify_domain
from model.moe import FineGrainedMoEModel, MoEConfig
from pipeline.compression import (
    CompressionStats,
    SharedPRFMaskCompressor,
    SubspaceProjectionCompressor,
)
from pipeline.tier3_spillover import Tier3SpilloverResult, Tier3StatelessWorker
from proto import control_pb2, dataplane_pb2
from training.zero_offload import StagedZeROOffloadAdamW


def canonical_fault_report_payload(rep: control_pb2.FaultReport) -> bytes:
    """Byte-for-byte mirror of Go's `reliability.CanonicalFaultReportPayload`."""
    rp = rep.reporter_peer_id.encode("utf-8")
    ap = rep.accused_peer_id.encode("utf-8")
    rs = rep.fault_reason.encode("utf-8")
    return b"".join(
        (
            struct.pack(">QI", rep.round_id, rep.pipeline_id),
            struct.pack(">I", len(rp)),
            rp,
            struct.pack(">I", rep.reporter_stage_index),
            struct.pack(">I", len(ap)),
            ap,
            struct.pack(">I", rep.accused_stage_index),
            struct.pack(">I", len(rs)),
            rs,
            struct.pack(">q", rep.detected_unix_ms),
        )
    )


def sign_fault_report(
    reporter_kp: KeyPair,
    round_id: int,
    pipeline_id: int,
    reporter_stage_index: int,
    accused_peer_id: str,
    accused_stage_index: int,
    fault_reason: str = "keepalive_timeout",
) -> control_pb2.FaultReport:
    """Construct and Ed25519-sign a neighbor `FaultReport` matching the Go coordinator contract."""
    rep = control_pb2.FaultReport(
        round_id=round_id,
        pipeline_id=pipeline_id,
        reporter_peer_id=reporter_kp.peer_id(),
        reporter_stage_index=reporter_stage_index,
        accused_peer_id=accused_peer_id,
        accused_stage_index=accused_stage_index,
        fault_reason=fault_reason,
        detected_unix_ms=int(time.time() * 1000),
        reporter_pub_key=reporter_kp.public_key(),
    )
    rep.reporter_sig = reporter_kp.sign_domain(
        DOMAIN_FAULT_REPORT, canonical_fault_report_payload(rep)
    )
    return rep


class PipelineCompressor(Protocol):
    mode: int

    def compress(
        self,
        tensor: torch.Tensor,
        round_id: int,
        micro_batch_id: int,
        src_stage: int,
        dst_stage: int,
        direction: int,
        nonce: int,
    ) -> tuple[dataplane_pb2.PipelineFrame, CompressionStats]: ...

    def decompress(
        self, frame: dataplane_pb2.PipelineFrame, device: torch.device | str = "cpu"
    ) -> torch.Tensor: ...


class FaultCoordinatorClient(Protocol):
    def report_fault(self, rep: control_pb2.FaultReport) -> control_pb2.FaultReportAck: ...


class LocalFaultCoordinator:
    """Thread-safe local replica of Go's `reliability.Tracker` for Phase 5 pipeline abort tests."""

    def __init__(
        self,
        stage_peers: list[tuple[str, bytes]],
        initial_score: float = 0.30,
        abort_penalty: float = 0.25,
    ) -> None:
        self._lock = threading.Lock()
        self._stage_peers = stage_peers  # [(peer_id, pub_key), ...] ordered 0..3
        self._abort_penalty = abort_penalty
        self.scores: dict[str, float] = {pid: initial_score for pid, _ in stage_peers}
        self.received_reports: list[control_pb2.FaultReport] = []
        self._pending: dict[tuple[int, int, int], set[int]] = {}
        self._penalized: set[tuple[int, int, int]] = set()

    def report_fault(self, rep: control_pb2.FaultReport) -> control_pb2.FaultReportAck:
        with self._lock:
            n = len(self._stage_peers)
            if rep.reporter_stage_index >= n or rep.accused_stage_index >= n:
                raise ValueError("stage index out of range")
            rep_pid, rep_pk = self._stage_peers[rep.reporter_stage_index]
            acc_pid, _ = self._stage_peers[rep.accused_stage_index]
            if rep.reporter_peer_id != rep_pid or rep.accused_peer_id != acc_pid:
                raise ValueError("reporter/accused peer mismatch")
            if abs(int(rep.reporter_stage_index) - int(rep.accused_stage_index)) != 1:
                raise ValueError("non-adjacent fault report rejected")
            if not verify_domain(
                rep_pk,
                DOMAIN_FAULT_REPORT,
                canonical_fault_report_payload(rep),
                rep.reporter_sig,
            ):
                raise ValueError("invalid Ed25519 signature on FaultReport")

            self.received_reports.append(rep)
            key = (int(rep.round_id), int(rep.pipeline_id), int(rep.accused_stage_index))
            reporters = self._pending.setdefault(key, set())
            reporters.add(int(rep.reporter_stage_index))

            required: set[int] = set()
            if rep.accused_stage_index > 0:
                required.add(int(rep.accused_stage_index) - 1)
            if rep.accused_stage_index + 1 < n:
                required.add(int(rep.accused_stage_index) + 1)

            # Interior stages require BOTH adjacent neighbors; boundary stages cannot be
            # unilaterally penalized by a single neighbor (preventing boundary griefing).
            is_boundary = len(required) < 2
            penalty_applied = False
            if not is_boundary and required.issubset(reporters) and key not in self._penalized:
                self._penalized.add(key)
                self.scores[acc_pid] = round(self.scores[acc_pid] - self._abort_penalty, 4)
                penalty_applied = True

            return control_pb2.FaultReportAck(
                accepted=True,
                penalty_applied=penalty_applied,
                spillover_to_tier3=True,
            )


class ThrottledPipelineBus:
    """In-process 4-stage pipeline transport simulating 50 Mbps upload + 25 ms RTT links
    (matching Linux `tc/netem` residential physics) with separate forward/backward
    directional streams and instant stage crash injection.
    """

    def __init__(
        self,
        num_stages: int = 4,
        upload_mbps: float = 50.0,
        rtt_ms: float = 25.0,
    ) -> None:
        self.num_stages = num_stages
        self.upload_bytes_per_sec = (upload_mbps * 1_000_000.0) / 8.0
        self.one_way_delay_sec = (rtt_ms / 1000.0) / 2.0
        self._fwd_queues: list[queue.Queue[dataplane_pb2.PipelineFrame]] = [
            queue.Queue() for _ in range(num_stages)
        ]
        self._bwd_queues: list[queue.Queue[dataplane_pb2.PipelineFrame]] = [
            queue.Queue() for _ in range(num_stages)
        ]
        self._lock = threading.Lock()
        self._dead_stages: set[int] = set()
        self.total_raw_fp16_bytes: int = 0
        self.total_compressed_bytes: int = 0
        self.frames_sent: int = 0

    def kill_stage(self, stage_idx: int) -> None:
        """Simulate abrupt mid-round disconnect / crash of Stage `stage_idx`."""
        with self._lock:
            self._dead_stages.add(stage_idx)

    def is_dead(self, stage_idx: int) -> bool:
        with self._lock:
            return stage_idx in self._dead_stages

    def send(self, frame: dataplane_pb2.PipelineFrame, stats: CompressionStats | None = None) -> None:
        if self.is_dead(frame.src_stage):
            raise ConnectionError(f"source stage {frame.src_stage} is dead")
        wire_bytes = len(frame.payload)
        tx_time = wire_bytes / self.upload_bytes_per_sec if self.upload_bytes_per_sec > 0 else 0.0
        # Enforce 50 Mbps serialization time + 12.5 ms one-way propagation delay (25 ms RTT).
        time.sleep(self.one_way_delay_sec + tx_time)

        with self._lock:
            if stats is not None:
                self.total_raw_fp16_bytes += stats.raw_fp16_bytes
                self.total_compressed_bytes += stats.compressed_bytes
            self.frames_sent += 1
            if frame.dst_stage in self._dead_stages:
                # Packets sent to a dead stage are silently dropped (triggers neighbor keepalive timeout!).
                return

        if frame.abort_signal:
            self._fwd_queues[frame.dst_stage].put(frame)
            self._bwd_queues[frame.dst_stage].put(frame)
        elif frame.direction == dataplane_pb2.PIPELINE_FRAME_DIRECTION_BACKWARD:
            self._bwd_queues[frame.dst_stage].put(frame)
        else:
            self._fwd_queues[frame.dst_stage].put(frame)

    def recv(
        self, stage_idx: int, direction: int, timeout_sec: float
    ) -> dataplane_pb2.PipelineFrame | None:
        q = (
            self._bwd_queues[stage_idx]
            if direction == dataplane_pb2.PIPELINE_FRAME_DIRECTION_BACKWARD
            else self._fwd_queues[stage_idx]
        )
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if self.is_dead(stage_idx):
                return None
            remaining = max(0.005, min(0.05, deadline - time.monotonic()))
            try:
                return q.get(timeout=remaining)
            except queue.Empty:
                continue
        return None


class PipelineStageModule(nn.Module):
    """Wraps a single stage [start_layer, end_layer) of a FineGrainedMoEModel."""

    def __init__(
        self,
        full_model: FineGrainedMoEModel,
        stage_index: int,
        num_stages: int = 4,
    ) -> None:
        super().__init__()
        self.cfg = full_model.cfg
        self.stage_index = stage_index
        self.num_stages = num_stages

        n_layers = len(full_model.layers)
        base = n_layers // num_stages
        rem = n_layers % num_stages
        start = sum(base + (1 if s < rem else 0) for s in range(stage_index))
        count = base + (1 if stage_index < rem else 0)
        end = start + count

        self.is_first = stage_index == 0
        self.is_last = stage_index == num_stages - 1
        self.tok_emb = full_model.tok_emb if self.is_first else None
        self.pos_emb = full_model.pos_emb if self.is_first else None
        self.layers = nn.ModuleList([full_model.layers[i] for i in range(start, end)])
        self.final_norm = full_model.final_norm if self.is_last else None
        self.lm_head = full_model.lm_head if self.is_last else None

    def forward_stage(
        self,
        x: torch.Tensor,
        targets: torch.Tensor | None = None,
    ) -> tuple[torch.Tensor, torch.Tensor | None, torch.Tensor]:
        if self.is_first:
            assert self.tok_emb is not None and self.pos_emb is not None
            positions = torch.arange(x.shape[1], device=x.device).unsqueeze(0)
            hidden = self.tok_emb(x) + self.pos_emb(positions)
        else:
            hidden = x

        total_aux = hidden.new_zeros((), dtype=torch.float32)
        for layer in self.layers:
            hidden, aux = layer(hidden)
            total_aux = total_aux + aux

        if self.is_last:
            assert self.final_norm is not None and self.lm_head is not None
            logits = self.lm_head(self.final_norm(hidden))
            loss = None
            if targets is not None:
                ce = F.cross_entropy(
                    logits.float().reshape(-1, logits.size(-1)),
                    targets.reshape(-1),
                )
                loss = ce + self.cfg.aux_loss_coef * (total_aux / max(1, self.cfg.n_layers))
            return logits, loss, total_aux
        return hidden, None, total_aux


@dataclass
class StageRunResult:
    stage_index: int
    peer_id: str
    aborted: bool = False
    microbatches_completed: int = 0
    mean_loss: float = float("nan")
    fault_report_sent: control_pb2.FaultReport | None = None
    fault_report_latency_sec: float = 0.0
    spillover: Tier3SpilloverResult | None = None
    step_committed: bool = False


def run_4stage_1f1b_pipeline(
    cfg: MoEConfig,
    round_id: int,
    pipeline_id: int,
    round_seed: bytes,
    stage_keypairs: list[KeyPair],
    microbatches: list[tuple[torch.Tensor, torch.Tensor]],
    bus: ThrottledPipelineBus,
    compressor_factory: Callable[[], PipelineCompressor],
    fault_coordinator: FaultCoordinatorClient,
    keepalive_timeout_sec: float = 1.0,
    round_end_monotonic: float | None = None,
    kill_stage_on_mb: tuple[int, int] | None = None,
    device: torch.device | str = "cpu",
) -> list[StageRunResult]:
    """Run all 4 latency-matched Tier 2 pipeline stages concurrently with 1F1B scheduling.

    If `kill_stage_on_mb = (stage_idx, mb_id)` is set, simulates a sudden crash of that stage
    mid-round, triggering adjacent neighbor-signed FaultReports, local abort, and immediate
    Tier 3 spillover on all 3 surviving stages until `round_end_monotonic`.
    """
    num_stages = 4
    assert len(stage_keypairs) == num_stages
    num_mb = len(microbatches)
    dev = torch.device(device)

    if round_end_monotonic is None:
        round_end_monotonic = time.monotonic() + 10.0

    # Partition a shared initial MoE model across the 4 stages + Host-RAM ZeRO-Offload optimizers.
    base_model = FineGrainedMoEModel(cfg)
    base_state = {k: v.detach().cpu().clone() for k, v in base_model.state_dict().items()}

    stage_modules: list[PipelineStageModule] = []
    stage_optimizers: list[StagedZeROOffloadAdamW] = []
    for s in range(num_stages):
        m = FineGrainedMoEModel(cfg)
        m.load_state_dict(base_state)
        sm = PipelineStageModule(m, stage_index=s, num_stages=num_stages).to(dev)
        opt = StagedZeROOffloadAdamW(sm, lr=2e-3, offload_to_cpu=True)
        stage_modules.append(sm)
        stage_optimizers.append(opt)

    peer_ids = [kp.peer_id() for kp in stage_keypairs]
    results: list[StageRunResult] = [
        StageRunResult(stage_index=s, peer_id=peer_ids[s]) for s in range(num_stages)
    ]
    kill_time_holder: list[float] = []
    kill_lock = threading.Lock()

    def _run_stage(s: int) -> None:
        kp = stage_keypairs[s]
        sm = stage_modules[s]
        opt = stage_optimizers[s]
        comp = compressor_factory()
        res = results[s]

        # 1F1B activation buffer: micro_batch_id -> (input_tensor, output_tensor, local_aux_loss)
        saved_io: dict[int, tuple[torch.Tensor | None, torch.Tensor, torch.Tensor | None]] = {}
        fwd_done = 0
        bwd_done = 0
        losses: list[float] = []
        warmup_steps = min(num_stages - 1 - s, num_mb)
        sm.zero_grad(set_to_none=True)

        def _trigger_abort(accused_stage: int | None, reason: str) -> None:
            res.aborted = True
            opt.discard_staged()
            # Notify the surviving adjacent neighbor (if any) so non-adjacent stages also abort fast!
            for nb in (s - 1, s + 1):
                if 0 <= nb < num_stages and nb != accused_stage and not bus.is_dead(nb):
                    try:
                        bus.send(
                            dataplane_pb2.PipelineFrame(
                                round_id=round_id,
                                pipeline_id=pipeline_id,
                                micro_batch_id=0,
                                src_stage=s,
                                dst_stage=nb,
                                abort_signal=True,
                            )
                        )
                    except ConnectionError:
                        pass

            # Only adjacent neighbors of the crashed stage submit signed FaultReports!
            if accused_stage is not None and abs(s - accused_stage) == 1:
                fr = sign_fault_report(
                    reporter_kp=kp,
                    round_id=round_id,
                    pipeline_id=pipeline_id,
                    reporter_stage_index=s,
                    accused_peer_id=peer_ids[accused_stage],
                    accused_stage_index=accused_stage,
                    fault_reason=reason,
                )
                ack = fault_coordinator.report_fault(fr)
                res.fault_report_sent = fr
                with kill_lock:
                    if kill_time_holder:
                        res.fault_report_latency_sec = max(0.0, time.monotonic() - kill_time_holder[0])
                assert ack.accepted and ack.spillover_to_tier3

            # Immediately transition surviving stage into Tier 3 stateless spillover until round boundary!
            spill_model = FineGrainedMoEModel(cfg).to(dev)
            spill_model.load_state_dict({k: v.to(dev) for k, v in base_state.items()})
            tier3_worker = Tier3StatelessWorker(
                keypair=kp, model=spill_model, device=dev
            )
            res.spillover = tier3_worker.run_until(
                round_id=round_id,
                deadline_monotonic=round_end_monotonic,
            )

        def _do_forward(mb_id: int) -> bool:
            if kill_stage_on_mb is not None and kill_stage_on_mb == (s, mb_id):
                with kill_lock:
                    kill_time_holder.append(time.monotonic())
                bus.kill_stage(s)
                res.aborted = True
                opt.discard_staged()
                return False

            if s == 0:
                inp = microbatches[mb_id][0].to(dev)
                out, _, aux = sm.forward_stage(inp)
                saved_io[mb_id] = (None, out, aux)
                frame, cstats = comp.compress(
                    out,
                    round_id=round_id,
                    micro_batch_id=mb_id,
                    src_stage=0,
                    dst_stage=1,
                    direction=dataplane_pb2.PIPELINE_FRAME_DIRECTION_FORWARD,
                    nonce=(round_id << 20) ^ (mb_id << 4) ^ 0,
                )
                bus.send(frame, stats=cstats)
                return True

            frame = bus.recv(
                s,
                dataplane_pb2.PIPELINE_FRAME_DIRECTION_FORWARD,
                timeout_sec=keepalive_timeout_sec,
            )
            if frame is None:
                _trigger_abort(s - 1, "keepalive_timeout")
                return False
            if frame.abort_signal:
                _trigger_abort(None, "peer_abort_signal")
                return False
            if (
                frame.round_id != round_id
                or frame.pipeline_id != pipeline_id
                or frame.micro_batch_id != mb_id
                or frame.src_stage != s - 1
            ):
                _trigger_abort(s - 1, "protocol_frame_mismatch")
                return False

            inp = comp.decompress(frame, device=dev).detach().requires_grad_(True)
            if s == num_stages - 1:
                targets = microbatches[mb_id][1].to(dev)
                _, loss, _ = sm.forward_stage(inp, targets=targets)
                assert loss is not None
                losses.append(float(loss.item()))
                saved_io[mb_id] = (inp, loss, None)
                return True

            out, _, aux = sm.forward_stage(inp)
            saved_io[mb_id] = (inp, out, aux)
            out_frame, cstats = comp.compress(
                out,
                round_id=round_id,
                micro_batch_id=mb_id,
                src_stage=s,
                dst_stage=s + 1,
                direction=dataplane_pb2.PIPELINE_FRAME_DIRECTION_FORWARD,
                nonce=(round_id << 20) ^ (mb_id << 4) ^ s,
            )
            bus.send(out_frame, stats=cstats)
            return True

        def _do_backward(mb_id: int) -> bool:
            if s == num_stages - 1:
                inp, loss, _ = saved_io.pop(mb_id)
                assert inp is not None
                (loss / num_mb).backward()
                assert inp.grad is not None
                grad_frame, cstats = comp.compress(
                    inp.grad,
                    round_id=round_id,
                    micro_batch_id=mb_id,
                    src_stage=s,
                    dst_stage=s - 1,
                    direction=dataplane_pb2.PIPELINE_FRAME_DIRECTION_BACKWARD,
                    nonce=(round_id << 20) ^ (mb_id << 4) ^ (s + 8),
                )
                bus.send(grad_frame, stats=cstats)
                return True

            frame = bus.recv(
                s,
                dataplane_pb2.PIPELINE_FRAME_DIRECTION_BACKWARD,
                timeout_sec=keepalive_timeout_sec,
            )
            if frame is None:
                _trigger_abort(s + 1, "keepalive_timeout")
                return False
            if frame.abort_signal:
                _trigger_abort(None, "peer_abort_signal")
                return False
            if (
                frame.round_id != round_id
                or frame.pipeline_id != pipeline_id
                or frame.micro_batch_id != mb_id
                or frame.src_stage != s + 1
            ):
                _trigger_abort(s + 1, "protocol_frame_mismatch")
                return False

            grad_out = comp.decompress(frame, device=dev)
            inp, out, aux = saved_io.pop(mb_id)
            if aux is not None and aux.requires_grad and cfg.aux_loss_coef > 0:
                aux_scaled = aux * (cfg.aux_loss_coef / max(1, cfg.n_layers) / num_mb)
                torch.autograd.backward([out, aux_scaled], [grad_out, None])
            else:
                out.backward(grad_out)
            if s > 0:
                assert inp is not None and inp.grad is not None
                grad_frame, cstats = comp.compress(
                    inp.grad,
                    round_id=round_id,
                    micro_batch_id=mb_id,
                    src_stage=s,
                    dst_stage=s - 1,
                    direction=dataplane_pb2.PIPELINE_FRAME_DIRECTION_BACKWARD,
                    nonce=(round_id << 20) ^ (mb_id << 4) ^ (s + 8),
                )
                bus.send(grad_frame, stats=cstats)
            return True

        # 1. 1F1B Warmup Phase
        for _ in range(warmup_steps):
            if not _do_forward(fwd_done):
                return
            fwd_done += 1

        # 2. 1F1B Steady-State Phase (strictly 1 Forward, 1 Backward)
        while fwd_done < num_mb:
            if not _do_forward(fwd_done):
                return
            fwd_done += 1
            if not _do_backward(bwd_done):
                return
            bwd_done += 1

        # 3. 1F1B Cooldown Phase
        while bwd_done < num_mb:
            if not _do_backward(bwd_done):
                return
            bwd_done += 1

        # Stage gradients and commit local Host-RAM ZeRO-Offload AdamW step!
        opt.stage_gradients_from_model()
        opt.commit_staged_step()
        res.microbatches_completed = num_mb
        res.step_committed = True
        if losses:
            res.mean_loss = sum(losses) / len(losses)

    threads = [threading.Thread(target=_run_stage, args=(s,), daemon=True) for s in range(num_stages)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30.0)
        assert not t.is_alive(), "pipeline stage thread hung!"

    return results
