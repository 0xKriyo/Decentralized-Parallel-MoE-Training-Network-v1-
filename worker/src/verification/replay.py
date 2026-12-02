"""Tier 1/2 2% Replay Auditing with drand-based selection, same-GPU-architecture
auditor routing, sparse-commitment single-step bisection, IEEE-754 ULP/mantissa
cross-GPU drift tolerance, and Ed25519-signed ReplayAuditVerdict emission.
"""

from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass
from typing import Callable

import numpy as np
import torch

from crypto import DOMAIN_AUDIT_VERDICT, KeyPair, verify_domain
from model.moe import FineGrainedMoEModel, MoEConfig
from model.sharding import compute_step_commitment
from proto import control_pb2, dataplane_pb2
from training.dylu import BatchLoader
from training.zero_offload import StagedZeROOffloadAdamW


@dataclass(frozen=True)
class PeerAuditProfile:
    peer_id: str
    tier: int  # control_pb2.Tier
    gpu_arch: str


@dataclass(frozen=True)
class AuditAssignment:
    challenge_id: str
    target_peer_id: str
    auditor_peer_id: str
    same_arch_matched: bool


def select_replay_audits(
    round_id: int,
    drand_randomness: bytes,
    submitted_targets: list[PeerAuditProfile],
    candidate_auditors: list[PeerAuditProfile],
    audit_rate: float = 0.02,
    force_min_audits: int = 0,
) -> list[AuditAssignment]:
    """Deterministically select `audit_rate` (2% prod / 20% CI) of Tier 1/2 peers for replay audit.

    Routes each audit to a same-architecture GPU peer when available, or to a Tier 1 auditor
    for Tier 2 stage logs (never assigning a peer to audit itself).
    """
    if not (0.0 <= audit_rate <= 1.0):
        raise ValueError(f"audit_rate must be in [0, 1], got {audit_rate}")

    scored_targets: list[tuple[int, PeerAuditProfile]] = []
    threshold = int(audit_rate * (1 << 64))
    selected_targets: list[PeerAuditProfile] = []

    for tgt in sorted(submitted_targets, key=lambda p: p.peer_id):
        digest = hashlib.sha256(
            b"dmoe-replay-select-v1:"
            + struct.pack(">Q", round_id)
            + drand_randomness
            + tgt.peer_id.encode("utf-8")
        ).digest()
        val = int.from_bytes(digest[:8], "big")
        scored_targets.append((val, tgt))
        if val < threshold:
            selected_targets.append(tgt)

    if len(selected_targets) < force_min_audits:
        scored_targets.sort(key=lambda pair: (pair[0], pair[1].peer_id))
        already = {t.peer_id for t in selected_targets}
        for _, tgt in scored_targets:
            if tgt.peer_id not in already:
                selected_targets.append(tgt)
                already.add(tgt.peer_id)
                if len(selected_targets) >= force_min_audits:
                    break

    assignments: list[AuditAssignment] = []
    for tgt in selected_targets:
        eligible = [a for a in candidate_auditors if a.peer_id != tgt.peer_id]
        if not eligible:
            continue
        # Priority 1: Same GPU architecture (Tier 1 preferred for Tier 2 targets)
        same_arch = [a for a in eligible if a.gpu_arch == tgt.gpu_arch]
        if tgt.tier == control_pb2.TIER_2:
            same_arch_t1 = [a for a in same_arch if a.tier == control_pb2.TIER_1]
            tier1_any = [a for a in eligible if a.tier == control_pb2.TIER_1]
            pool = same_arch_t1 or same_arch or tier1_any or eligible
            same_arch_matched = bool(same_arch_t1 or same_arch)
        else:
            pool = same_arch or eligible
            same_arch_matched = bool(same_arch)

        # Deterministic VRF pick inside the routing pool
        pool_sorted = sorted(
            pool,
            key=lambda a: hashlib.sha256(
                b"dmoe-auditor-route-v1:"
                + drand_randomness
                + tgt.peer_id.encode("utf-8")
                + a.peer_id.encode("utf-8")
            ).digest(),
        )
        auditor = pool_sorted[0]
        cid = hashlib.sha256(
            struct.pack(">Q", round_id)
            + drand_randomness
            + tgt.peer_id.encode("utf-8")
            + auditor.peer_id.encode("utf-8")
        ).hexdigest()[:24]
        assignments.append(
            AuditAssignment(
                challenge_id=f"audit-{round_id}-{cid}",
                target_peer_id=tgt.peer_id,
                auditor_peer_id=auditor.peer_id,
                same_arch_matched=same_arch_matched,
            )
        )
    return assignments


@dataclass(frozen=True)
class DriftMetrics:
    within_tolerance: bool
    max_ulp_delta: float
    max_abs_delta: float
    max_rel_l2_delta: float


def ieee754_float32_ulp_distance(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Compute exact IEEE-754 float32 ULP distance between two finite float32 arrays.

    Maps sign-magnitude IEEE-754 bit patterns monotonically into signed int64 so
    -0.0 and +0.0 both map to 0, negative floats map below 0, and positive floats map above 0.
    """
    a32 = np.ascontiguousarray(a, dtype=np.float32)
    b32 = np.ascontiguousarray(b, dtype=np.float32)
    ia = a32.view(np.int32).astype(np.int64)
    ib = b32.view(np.int32).astype(np.int64)
    oa = np.where(ia < 0, -(ia & 0x7FFFFFFF), ia)
    ob = np.where(ib < 0, -(ib & 0x7FFFFFFF), ib)
    return np.abs(oa - ob)


def compare_parameter_states(
    expected_state: dict[str, torch.Tensor],
    observed_state: dict[str, torch.Tensor],
    max_ulp_tolerance: int = 64,
    abs_noise_floor: float = 2e-5,
    max_rel_l2_tolerance: float = 1e-3,
) -> DriftMetrics:
    """Compare two FP32 parameter snapshots under controlled IEEE-754 lower-mantissa error bounds.

    An individual float32 coordinate passes iff it is finite AND (`|a - b| <= abs_noise_floor` OR
    `ulp(a, b) <= max_ulp_tolerance`). The overall state passes iff all keys match, all tensors
    are finite, ALL coordinates pass, AND per-tensor relative L2 drift stays within
    `max_rel_l2_tolerance`.
    """
    if set(expected_state.keys()) != set(observed_state.keys()):
        return DriftMetrics(False, float("inf"), float("inf"), float("inf"))

    max_ulp = 0.0
    max_abs = 0.0
    max_rel_l2 = 0.0
    all_ok = True

    for name in sorted(expected_state.keys()):
        exp_t = expected_state[name].detach().to(device="cpu", dtype=torch.float32)
        obs_t = observed_state[name].detach().to(device="cpu", dtype=torch.float32)
        if exp_t.shape != obs_t.shape:
            return DriftMetrics(False, float("inf"), float("inf"), float("inf"))

        a = exp_t.numpy()
        b = obs_t.numpy()
        if not (np.all(np.isfinite(a)) and np.all(np.isfinite(b))):
            return DriftMetrics(False, float("inf"), float("inf"), float("inf"))

        abs_diff = np.abs(a - b)
        ulp_diff = ieee754_float32_ulp_distance(a, b)

        # Only count ULP distance on coordinates above the near-zero subnormal/zero-crossing floor.
        above_floor = abs_diff > abs_noise_floor
        if np.any(above_floor):
            coord_ulp_max = float(ulp_diff[above_floor].max())
            if coord_ulp_max > max_ulp:
                max_ulp = coord_ulp_max
            if coord_ulp_max > max_ulp_tolerance:
                all_ok = False
        else:
            # Record observed ULP for telemetry even when inside near-zero floor.
            finite_ulp = float(ulp_diff.max()) if ulp_diff.size > 0 else 0.0
            if finite_ulp > max_ulp:
                max_ulp = finite_ulp

        cur_abs = float(abs_diff.max()) if abs_diff.size > 0 else 0.0
        if cur_abs > max_abs:
            max_abs = cur_abs

        denom = float(np.linalg.norm(a.ravel())) + 1e-12
        rel_l2 = float(np.linalg.norm((a - b).ravel())) / denom
        if rel_l2 > max_rel_l2:
            max_rel_l2 = rel_l2
        if rel_l2 > max_rel_l2_tolerance:
            all_ok = False

    return DriftMetrics(
        within_tolerance=all_ok,
        max_ulp_delta=max_ulp,
        max_abs_delta=max_abs,
        max_rel_l2_delta=max_rel_l2,
    )


def canonical_audit_verdict_payload(verdict: dataplane_pb2.ReplayAuditVerdict) -> bytes:
    """Byte-for-byte mirror of Go's `server.CanonicalAuditVerdictPayload`."""
    cid = verdict.challenge_id.encode("utf-8")
    tid = verdict.target_peer_id.encode("utf-8")
    aid = verdict.auditor_peer_id.encode("utf-8")
    arch = verdict.auditor_gpu_arch.encode("utf-8")
    return b"".join(
        (
            struct.pack(">I", len(cid)),
            cid,
            struct.pack(">Q", verdict.round_id),
            struct.pack(">I", len(tid)),
            tid,
            struct.pack(">I", len(aid)),
            aid,
            struct.pack(">I", int(verdict.outcome)),
            struct.pack(">Q", verdict.divergent_step_index),
            struct.pack(">I", len(verdict.expected_step_hash)),
            verdict.expected_step_hash,
            struct.pack(">I", len(verdict.observed_step_hash)),
            verdict.observed_step_hash,
            struct.pack(">dd", float(verdict.max_ulp_delta), float(verdict.max_abs_delta)),
            struct.pack(">I", len(arch)),
            arch,
            struct.pack(">q", verdict.verified_unix_ms),
        )
    )


def sign_audit_verdict(
    auditor_kp: KeyPair, verdict: dataplane_pb2.ReplayAuditVerdict
) -> dataplane_pb2.ReplayAuditVerdict:
    verdict.auditor_peer_id = auditor_kp.peer_id()
    verdict.auditor_pub_key = auditor_kp.public_key()
    verdict.auditor_sig = auditor_kp.sign_domain(
        DOMAIN_AUDIT_VERDICT, canonical_audit_verdict_payload(verdict)
    )
    return verdict


def verify_audit_verdict_signature(verdict: dataplane_pb2.ReplayAuditVerdict) -> bool:
    if verdict.auditor_peer_id != verdict.auditor_pub_key.hex():
        return False
    return verify_domain(
        verdict.auditor_pub_key,
        DOMAIN_AUDIT_VERDICT,
        canonical_audit_verdict_payload(verdict),
        verdict.auditor_sig,
    )


@dataclass
class RecordedTrainingTrace:
    """Step-by-step verifiable trace captured during a 50-step training segment.

    In production, workers emit sparse SHA-256 commitments every 50 steps; if a segment's
    endpoint diverges beyond IEEE-754 error bounds, interactive bisection queries the target's
    midpoint state (at log2(50) <= 6 round-trips) to isolate the exact first divergent step.
    """

    segment_start_step: int
    segment_end_step: int
    shard_offsets: list[tuple[int, int]]  # [(dataset_offset, token_count), ...]
    step_states: dict[int, dict[str, torch.Tensor]]  # step_idx -> FP32 CPU parameter snapshot
    step_commitments: dict[int, dataplane_pb2.SparseStepCommitment]


def record_worker_segment(
    cfg: MoEConfig,
    initial_weights: dict[str, torch.Tensor],
    shard_offsets: list[tuple[int, int]],
    batch_loader: BatchLoader,
    lr: float = 2e-3,
    weight_decay: float = 0.01,
    step_hook: Callable[[int, StagedZeROOffloadAdamW], None] | None = None,
    device: torch.device | str = "cpu",
) -> RecordedTrainingTrace:
    """Execute a deterministic training segment (e.g. 50 inner steps), optionally injecting
    a hook (cross-GPU ULP rounding noise OR stealthy low-magnitude poisoning at step t*).
    """
    dev = torch.device(device)
    model = FineGrainedMoEModel(cfg).to(dev)
    opt = StagedZeROOffloadAdamW(model, lr=lr, weight_decay=weight_decay, offload_to_cpu=True)
    opt.load_master_weights(initial_weights)

    step_states: dict[int, dict[str, torch.Tensor]] = {
        0: opt.snapshot_master_weights_cpu()
    }
    step_commitments: dict[int, dataplane_pb2.SparseStepCommitment] = {
        0: compute_step_commitment(0, opt.master_params, rng_state=b"deterministic-segment")
    }

    model.train()
    for idx, (offset, tok_count) in enumerate(shard_offsets, start=1):
        x, y = batch_loader(offset, tok_count)
        model.zero_grad(set_to_none=True)
        _, loss, _ = model(x.to(dev), targets=y.to(dev))
        assert loss is not None
        loss.backward()
        opt.stage_gradients_from_model()
        opt.commit_staged_step()

        if step_hook is not None:
            step_hook(idx, opt)

        snap = opt.snapshot_master_weights_cpu()
        step_states[idx] = snap
        step_commitments[idx] = compute_step_commitment(
            idx, opt.master_params, rng_state=b"deterministic-segment"
        )

    return RecordedTrainingTrace(
        segment_start_step=0,
        segment_end_step=len(shard_offsets),
        shard_offsets=list(shard_offsets),
        step_states=step_states,
        step_commitments=step_commitments,
    )


class ReplayAuditor:
    """Replays a challenged 50-step segment and runs binary-search single-step bisection
    whenever the segment endpoint exceeds IEEE-754 cross-GPU mantissa tolerance.
    """

    def __init__(
        self,
        auditor_kp: KeyPair,
        cfg: MoEConfig,
        batch_loader: BatchLoader,
        lr: float = 2e-3,
        weight_decay: float = 0.01,
        max_ulp_tolerance: int = 64,
        abs_noise_floor: float = 2e-5,
        max_rel_l2_tolerance: float = 1e-3,
        auditor_gpu_arch: str = "cpu",
        device: torch.device | str = "cpu",
    ) -> None:
        self.auditor_kp = auditor_kp
        self.cfg = cfg
        self.batch_loader = batch_loader
        self.lr = lr
        self.weight_decay = weight_decay
        self.max_ulp_tolerance = max_ulp_tolerance
        self.abs_noise_floor = abs_noise_floor
        self.max_rel_l2_tolerance = max_rel_l2_tolerance
        self.auditor_gpu_arch = auditor_gpu_arch
        self.device = torch.device(device)

    def audit_segment(
        self,
        challenge_id: str,
        round_id: int,
        target_peer_id: str,
        initial_weights: dict[str, torch.Tensor],
        claimed_trace: RecordedTrainingTrace,
    ) -> dataplane_pb2.ReplayAuditVerdict:
        """Replay the segment honestly, check IEEE-754 drift bounds, and bisect to the first divergent step."""
        honest_trace = record_worker_segment(
            cfg=self.cfg,
            initial_weights=initial_weights,
            shard_offsets=claimed_trace.shard_offsets,
            batch_loader=self.batch_loader,
            lr=self.lr,
            weight_decay=self.weight_decay,
            step_hook=None,
            device=self.device,
        )

        end_step = claimed_trace.segment_end_step
        end_metrics = compare_parameter_states(
            honest_trace.step_states[end_step],
            claimed_trace.step_states[end_step],
            max_ulp_tolerance=self.max_ulp_tolerance,
            abs_noise_floor=self.abs_noise_floor,
            max_rel_l2_tolerance=self.max_rel_l2_tolerance,
        )

        if end_metrics.within_tolerance:
            verdict = dataplane_pb2.ReplayAuditVerdict(
                challenge_id=challenge_id,
                round_id=round_id,
                target_peer_id=target_peer_id,
                outcome=dataplane_pb2.AUDIT_OUTCOME_PASS,
                divergent_step_index=0,
                expected_step_hash=honest_trace.step_commitments[end_step].combined_hash,
                observed_step_hash=claimed_trace.step_commitments[end_step].combined_hash,
                max_ulp_delta=end_metrics.max_ulp_delta,
                max_abs_delta=end_metrics.max_abs_delta,
                auditor_gpu_arch=self.auditor_gpu_arch,
                verified_unix_ms=int(time.time() * 1000),
            )
            return sign_audit_verdict(self.auditor_kp, verdict)

        # Single-step binary-search bisection across [1, end_step] to isolate exact first tampered step!
        lo = 1
        hi = end_step
        first_bad_step = end_step
        first_bad_metrics = end_metrics

        while lo <= hi:
            mid = (lo + hi) // 2
            m = compare_parameter_states(
                honest_trace.step_states[mid],
                claimed_trace.step_states[mid],
                max_ulp_tolerance=self.max_ulp_tolerance,
                abs_noise_floor=self.abs_noise_floor,
                max_rel_l2_tolerance=self.max_rel_l2_tolerance,
            )
            if not m.within_tolerance:
                first_bad_step = mid
                first_bad_metrics = m
                hi = mid - 1
            else:
                lo = mid + 1

        verdict = dataplane_pb2.ReplayAuditVerdict(
            challenge_id=challenge_id,
            round_id=round_id,
            target_peer_id=target_peer_id,
            outcome=dataplane_pb2.AUDIT_OUTCOME_CHEAT_DETECTED,
            divergent_step_index=first_bad_step,
            expected_step_hash=honest_trace.step_commitments[first_bad_step].combined_hash,
            observed_step_hash=claimed_trace.step_commitments[first_bad_step].combined_hash,
            max_ulp_delta=first_bad_metrics.max_ulp_delta,
            max_abs_delta=first_bad_metrics.max_abs_delta,
            auditor_gpu_arch=self.auditor_gpu_arch,
            verified_unix_ms=int(time.time() * 1000),
        )
        return sign_audit_verdict(self.auditor_kp, verdict)
