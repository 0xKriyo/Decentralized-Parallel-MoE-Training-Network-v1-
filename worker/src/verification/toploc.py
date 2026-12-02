"""Tier 3 TOPLOC polynomial activation fingerprint spot-checking verifier (~1% production / 20% CI)."""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass

import numpy as np
import torch

from model.moe import FineGrainedMoEModel
from pipeline.tier3_spillover import (
    compute_toploc_polynomial_fingerprint,
    verify_toploc_signature,
)
from proto import dataplane_pb2


@dataclass
class TOPLOCSpotCheckResult:
    task_id: str
    worker_peer_id: str
    passed: bool
    max_coeff_delta: float
    index_overlap: float
    reason: str


def select_toploc_spot_checks(
    proofs: list[dataplane_pb2.TOPLOCProof],
    drand_randomness: bytes,
    audit_rate: float = 0.01,
) -> list[dataplane_pb2.TOPLOCProof]:
    """Deterministically select `audit_rate` fraction of Tier 3 TOPLOC proofs using drand randomness."""
    if not (0.0 <= audit_rate <= 1.0):
        raise ValueError(f"audit_rate must be in [0, 1], got {audit_rate}")
    threshold = int(audit_rate * (1 << 64))
    selected: list[dataplane_pb2.TOPLOCProof] = []
    for p in proofs:
        tid_b = p.task_id.encode("utf-8")
        pid_b = p.worker_peer_id.encode("utf-8")
        digest = hashlib.sha256(
            b"dmoe-toploc-select-v1:"
            + drand_randomness
            + struct.pack(">I", len(tid_b))
            + tid_b
            + struct.pack(">I", len(pid_b))
            + pid_b
        ).digest()
        val = int.from_bytes(digest[:8], "big")
        if val < threshold:
            selected.append(p)
    return selected


@torch.no_grad()
def verify_toploc_proof(
    proof: dataplane_pb2.TOPLOCProof,
    model: FineGrainedMoEModel,
    prompt_len: int = 8,
    gen_tokens: int = 8,
    epsilon: float = 1e-2,
    min_index_overlap: float = 0.75,
    expected_top_k: int = 8,
    expected_round_id: int | None = None,
    expected_checkpoint_blake3: str | None = None,
    device: torch.device | str = "cpu",
) -> TOPLOCSpotCheckResult:
    """Re-execute a Tier 3 rollout task and check its TOPLOC polynomial fingerprint within `epsilon`."""
    if not verify_toploc_signature(proof):
        return TOPLOCSpotCheckResult(
            task_id=proof.task_id,
            worker_peer_id=proof.worker_peer_id,
            passed=False,
            max_coeff_delta=float("inf"),
            index_overlap=0.0,
            reason="invalid Ed25519 signature",
        )
    if expected_round_id is not None and proof.round_id != expected_round_id:
        return TOPLOCSpotCheckResult(
            task_id=proof.task_id,
            worker_peer_id=proof.worker_peer_id,
            passed=False,
            max_coeff_delta=float("inf"),
            index_overlap=0.0,
            reason=f"round_id {proof.round_id} != expected {expected_round_id}",
        )
    if (
        expected_checkpoint_blake3 is not None
        and proof.model_checkpoint_blake3 != expected_checkpoint_blake3
    ):
        return TOPLOCSpotCheckResult(
            task_id=proof.task_id,
            worker_peer_id=proof.worker_peer_id,
            passed=False,
            max_coeff_delta=float("inf"),
            index_overlap=0.0,
            reason="model_checkpoint_blake3 mismatch",
        )

    dev = torch.device(device)
    model.eval()
    vocab = model.cfg.vocab_size
    seed = int.from_bytes(
        hashlib.sha256(proof.task_id.encode("utf-8")).digest()[:8], "big"
    ) & 0x7FFF_FFFF_FFFF_FFFF
    g = torch.Generator(device="cpu").manual_seed(seed)
    tokens = torch.randint(0, vocab, (1, prompt_len), generator=g, device="cpu").to(dev)

    last_hidden = None
    for _ in range(gen_tokens):
        if tokens.shape[1] >= model.cfg.max_seq_len:
            break
        hidden = model.embed(tokens)
        hidden, _ = model.forward_layers(hidden, 0, len(model.layers))
        last_hidden = hidden
        logits = model.project_head(hidden[:, -1:, :])
        next_tok = logits.argmax(dim=-1)
        tokens = torch.cat([tokens, next_tok], dim=1)

    assert last_hidden is not None
    if int(proof.token_count) != int(tokens.shape[1]):
        return TOPLOCSpotCheckResult(
            task_id=proof.task_id,
            worker_peer_id=proof.worker_peer_id,
            passed=False,
            max_coeff_delta=float("inf"),
            index_overlap=0.0,
            reason=f"token_count {proof.token_count} != expected {int(tokens.shape[1])}",
        )

    required_k = min(expected_top_k, model.cfg.d_model)
    claimed_indices = [int(i) for i in proof.topk_indices]
    if (
        len(claimed_indices) != required_k
        or len(set(claimed_indices)) != required_k
        or len(claimed_indices) != len(proof.poly_coefficients)
    ):
        return TOPLOCSpotCheckResult(
            task_id=proof.task_id,
            worker_peer_id=proof.worker_peer_id,
            passed=False,
            max_coeff_delta=float("inf"),
            index_overlap=0.0,
            reason=f"malformed or downgraded topk_indices (expected {required_k} distinct indices)",
        )

    expected_indices, expected_coeffs = compute_toploc_polynomial_fingerprint(
        last_hidden, top_k=required_k
    )

    exp_map = {idx: np.frombuffer(c, dtype="<f4") for idx, c in zip(expected_indices, expected_coeffs)}
    clm_map: dict[int, np.ndarray] = {}
    for idx, c in zip(claimed_indices, proof.poly_coefficients):
        if len(c) == 0 or len(c) % 4 != 0:
            return TOPLOCSpotCheckResult(
                task_id=proof.task_id,
                worker_peer_id=proof.worker_peer_id,
                passed=False,
                max_coeff_delta=float("inf"),
                index_overlap=0.0,
                reason="malformed poly_coefficients byte length",
            )
        arr = np.frombuffer(c, dtype="<f4")
        if not np.all(np.isfinite(arr)):
            return TOPLOCSpotCheckResult(
                task_id=proof.task_id,
                worker_peer_id=proof.worker_peer_id,
                passed=False,
                max_coeff_delta=float("inf"),
                index_overlap=0.0,
                reason="non-finite NaN/Inf polynomial coefficients",
            )
        clm_map[idx] = arr

    overlap_keys = set(exp_map.keys()) & set(clm_map.keys())
    overlap_ratio = len(overlap_keys) / max(1, len(exp_map))
    if overlap_ratio < min_index_overlap:
        return TOPLOCSpotCheckResult(
            task_id=proof.task_id,
            worker_peer_id=proof.worker_peer_id,
            passed=False,
            max_coeff_delta=float("inf"),
            index_overlap=overlap_ratio,
            reason=f"top-k index overlap {overlap_ratio:.2f} < {min_index_overlap:.2f}",
        )

    max_delta = 0.0
    for idx in overlap_keys:
        c_exp = exp_map[idx]
        c_clm = clm_map[idx]
        if c_exp.shape != c_clm.shape:
            return TOPLOCSpotCheckResult(
                task_id=proof.task_id,
                worker_peer_id=proof.worker_peer_id,
                passed=False,
                max_coeff_delta=float("inf"),
                index_overlap=overlap_ratio,
                reason="polynomial degree mismatch",
            )
        diff = np.abs(c_exp - c_clm)
        if not np.all(np.isfinite(diff)):
            return TOPLOCSpotCheckResult(
                task_id=proof.task_id,
                worker_peer_id=proof.worker_peer_id,
                passed=False,
                max_coeff_delta=float("inf"),
                index_overlap=overlap_ratio,
                reason="non-finite coefficient delta",
            )
        delta = float(np.max(diff))
        if not math.isfinite(delta) or delta > max_delta:
            max_delta = delta

    passed = math.isfinite(max_delta) and max_delta <= epsilon
    return TOPLOCSpotCheckResult(
        task_id=proof.task_id,
        worker_peer_id=proof.worker_peer_id,
        passed=passed,
        max_coeff_delta=max_delta,
        index_overlap=overlap_ratio,
        reason="ok" if passed else f"poly coeff delta {max_delta:.6f} > epsilon {epsilon:.6f}",
    )
