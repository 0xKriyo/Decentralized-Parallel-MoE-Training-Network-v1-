"""SparseLoCo outer pseudo-gradient compression (Top-k + 2-bit quantization + local
error feedback) and standardized FP32 token-weighted outer Nesterov momentum merge.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass

import numpy as np
import torch

from crypto import (
    DOMAIN_COMMIT_ACK,
    DOMAIN_SPARSELOCO_ENVELOPE,
    KeyPair,
    canonical_commit_ack_payload,
    verify_domain,
)
from proto import dataplane_pb2


def _pack_2bit(values: np.ndarray) -> bytes:
    """Pack uint8 values in [0, 3] into 2 bits per element (4 values per byte)."""
    n = values.shape[0]
    padded_len = ((n + 3) // 4) * 4
    if padded_len != n:
        padded = np.zeros(padded_len, dtype=np.uint8)
        padded[:n] = values
    else:
        padded = values.astype(np.uint8, copy=False)
    grouped = padded.reshape(-1, 4)
    packed = (
        grouped[:, 0]
        | (grouped[:, 1] << 2)
        | (grouped[:, 2] << 4)
        | (grouped[:, 3] << 6)
    ).astype(np.uint8)
    return packed.tobytes()


def _unpack_2bit(raw: bytes, count: int) -> np.ndarray:
    """Unpack 2-bit quantized values back into uint8 array of length `count`."""
    arr = np.frombuffer(raw, dtype=np.uint8)
    out = np.empty(arr.shape[0] * 4, dtype=np.uint8)
    out[0::4] = arr & 0x03
    out[1::4] = (arr >> 2) & 0x03
    out[2::4] = (arr >> 4) & 0x03
    out[3::4] = (arr >> 6) & 0x03
    return out[:count]


DENSE_BF16_SCALE_SENTINEL = -1.0


def is_sparseloco_exempt(param_name: str) -> bool:
    """Router/gating and LayerNorm/RMSNorm parameters are exempt from 2-bit Top-k sparsification
    and are synchronized densely in BF16 to prevent router collapse and scale drift."""
    low = param_name.lower()
    return (
        ".router." in low
        or low.startswith("router.")
        or "router.gate" in low
        or "_norm." in low
        or "final_norm." in low
        or "rmsnorm" in low
        or "layernorm" in low
        or ".ln_" in low
        or low.startswith("ln_")
    )


class SparseLoCoCompressor:
    """Top-k sparsification + 2-bit quantization with persistent local error feedback
    keyed by `(expert_group_id, param_name)`.

    - Expert FFNs, attention projections, and embeddings use Top-k + 2-bit quantization + EF.
    - Router/gating and RMSNorm/LayerNorm parameters are exempt from 2-bit sparsification
      and synchronized densely in BF16 (with residual EF conservation).
    """

    def __init__(self, topk_ratio: float = 0.05) -> None:
        if not (0.0 < topk_ratio <= 1.0):
            raise ValueError(f"topk_ratio must be in (0, 1], got {topk_ratio}")
        self.topk_ratio = topk_ratio
        self.error_feedback_by_group: dict[tuple[int, str], torch.Tensor] = {}
        # Backwards-compatible view for default expert_group_id=0.
        self.error_feedback: dict[str, torch.Tensor] = {}

    def get_error_feedback(self, expert_group_id: int, param_name: str) -> torch.Tensor | None:
        return self.error_feedback_by_group.get((int(expert_group_id), param_name))

    def compress_pseudo_gradients(
        self,
        initial_weights: dict[str, torch.Tensor],
        final_weights: dict[str, torch.Tensor],
        expert_group_id: int = 0,
    ) -> list[dataplane_pb2.SparseLoCoChunk]:
        """Compute Δθ = θ^(0) - θ^(H), apply group-scoped error feedback + BF16 (for exempt
        router/norm params) or Top-k + 2-bit quantization (for expert FFNs & projections)."""
        eg = int(expert_group_id)
        chunks: list[dataplane_pb2.SparseLoCoChunk] = []
        for name in sorted(initial_weights.keys()):
            w0 = initial_weights[name].detach().to(device="cpu", dtype=torch.float32)
            wh = final_weights[name].detach().to(device="cpu", dtype=torch.float32)
            delta = w0 - wh

            ef_key = (eg, name)
            prev_err = self.error_feedback_by_group.get(ef_key)
            g_acc = delta if prev_err is None else (delta + prev_err)
            flat = g_acc.reshape(-1)
            total = flat.numel()

            if is_sparseloco_exempt(name):
                # Exempt router/gating & RMSNorm/LayerNorm: dense BF16 sync (zero 2-bit Top-k loss).
                bf16_t = flat.to(torch.bfloat16)
                reconstructed = bf16_t.to(torch.float32)
                residual = (flat - reconstructed).view_as(delta).clone()
                self.error_feedback_by_group[ef_key] = residual
                if eg == 0:
                    self.error_feedback[name] = residual
                raw_bf16 = bf16_t.view(torch.uint16).numpy().astype("<u2", copy=False).tobytes()
                chunks.append(
                    dataplane_pb2.SparseLoCoChunk(
                        tensor_name=name,
                        total_elements=total,
                        topk_count=total,
                        indices_bytes=b"",
                        quantized_2bit_values=raw_bf16,
                        scale_factor=DENSE_BF16_SCALE_SENTINEL,
                        zero_point=0.0,
                    )
                )
                continue

            k = max(1, min(total, int(math.ceil(total * self.topk_ratio))))

            # Deterministic top-k selection by absolute magnitude.
            _, topk_idx = torch.topk(flat.abs(), k=k, largest=True, sorted=True)
            topk_vals = flat[topk_idx]

            vmin = float(topk_vals.min().item())
            vmax = float(topk_vals.max().item())
            span = vmax - vmin
            if span < 1e-12:
                scale = 1.0
                zero_point = vmin
                q_np = np.zeros(k, dtype=np.uint8)
                deq_vals = torch.full((k,), zero_point, dtype=torch.float32)
            else:
                scale = span / 3.0
                zero_point = vmin
                q_tensor = torch.round((topk_vals - zero_point) / scale).clamp(0, 3).to(torch.uint8)
                q_np = q_tensor.numpy()
                deq_vals = q_tensor.to(torch.float32) * scale + zero_point

            # Update group-scoped local error feedback with exact unsent + quantization residual.
            reconstructed = torch.zeros_like(flat)
            reconstructed[topk_idx] = deq_vals
            residual = (flat - reconstructed).view_as(delta).clone()
            self.error_feedback_by_group[ef_key] = residual
            if eg == 0:
                self.error_feedback[name] = residual

            indices_np = topk_idx.to(torch.int64).numpy().astype("<u4")
            chunks.append(
                dataplane_pb2.SparseLoCoChunk(
                    tensor_name=name,
                    total_elements=total,
                    topk_count=k,
                    indices_bytes=indices_np.tobytes(),
                    quantized_2bit_values=_pack_2bit(q_np),
                    scale_factor=float(scale),
                    zero_point=float(zero_point),
                )
            )
        return chunks


def decompress_chunks(
    chunks: list[dataplane_pb2.SparseLoCoChunk],
    shapes: dict[str, torch.Size],
) -> dict[str, torch.Tensor]:
    """Reconstruct standardized FP32 sparse/dense-BF16 pseudo-gradient tensors from SparseLoCoChunks."""
    deltas: dict[str, torch.Tensor] = {}
    for ch in chunks:
        if ch.tensor_name not in shapes:
            continue
        if ch.tensor_name in deltas:
            raise ValueError(f"duplicate tensor chunk {ch.tensor_name}")
        shape = shapes[ch.tensor_name]
        expected_total = int(shape.numel())
        total = int(ch.total_elements)
        if total != expected_total:
            raise ValueError(
                f"chunk {ch.tensor_name}: total_elements {total} != expected {expected_total}"
            )
        k = int(ch.topk_count)
        if k < 0 or k > expected_total:
            raise ValueError(
                f"chunk {ch.tensor_name}: invalid topk_count {k} for total {expected_total}"
            )
        if not (math.isfinite(ch.scale_factor) and math.isfinite(ch.zero_point)):
            raise ValueError(f"chunk {ch.tensor_name}: non-finite scale_factor or zero_point")

        # Dense BF16 path for exempt router/gating & norm parameters.
        if ch.scale_factor == DENSE_BF16_SCALE_SENTINEL and len(ch.indices_bytes) == 0:
            if k != expected_total:
                raise ValueError(
                    f"chunk {ch.tensor_name}: dense BF16 topk_count {k} != expected {expected_total}"
                )
            if len(ch.quantized_2bit_values) != expected_total * 2:
                raise ValueError(
                    f"chunk {ch.tensor_name}: dense BF16 payload length {len(ch.quantized_2bit_values)} != {expected_total * 2}"
                )
            u16 = np.frombuffer(ch.quantized_2bit_values, dtype="<u2").copy()
            t = torch.from_numpy(u16).view(torch.bfloat16).to(torch.float32)
            if not torch.isfinite(t).all():
                raise ValueError(f"chunk {ch.tensor_name}: dense BF16 values contain NaN/Inf")
            deltas[ch.tensor_name] = t.view(shape)
            continue

        if len(ch.indices_bytes) != k * 4:
            raise ValueError(
                f"chunk {ch.tensor_name}: indices_bytes length {len(ch.indices_bytes)} != {k * 4}"
            )
        min_packed = (k + 3) // 4
        if len(ch.quantized_2bit_values) < min_packed:
            raise ValueError(
                f"chunk {ch.tensor_name}: quantized_2bit_values length {len(ch.quantized_2bit_values)} < {min_packed}"
            )
        indices = np.frombuffer(ch.indices_bytes, dtype="<u4")
        if k > 0 and int(indices.max()) >= expected_total:
            raise ValueError(
                f"chunk {ch.tensor_name}: index {int(indices.max())} out of bounds for {expected_total}"
            )
        q_vals = _unpack_2bit(ch.quantized_2bit_values, k).astype(np.float32)
        deq = q_vals * np.float32(ch.scale_factor) + np.float32(ch.zero_point)
        if not np.all(np.isfinite(deq)):
            raise ValueError(f"chunk {ch.tensor_name}: dequantized values contain NaN/Inf")

        flat = np.zeros(expected_total, dtype=np.float32)
        flat[indices] = deq
        deltas[ch.tensor_name] = torch.from_numpy(flat).view(shape)
    return deltas


def canonical_envelope_digest(env: dataplane_pb2.SparseLoCoEnvelope) -> bytes:
    """Compute a deterministic SHA-256 digest of a SparseLoCoEnvelope (excluding sender_sig)."""
    h = hashlib.sha256()
    h.update(b"dmoe-sparseloco-envelope-v1:")
    h.update(struct.pack(">QI", env.round_id, env.expert_group_id))
    sender_b = env.sender_peer_id.encode("utf-8")
    h.update(struct.pack(">I", len(sender_b)))
    h.update(sender_b)
    h.update(env.sender_pub_key)
    h.update(struct.pack(">QI", env.total_tokens_processed, env.inner_steps))
    ckpt_b = env.base_checkpoint_blake3.encode("utf-8")
    h.update(struct.pack(">I", len(ckpt_b)))
    h.update(ckpt_b)
    h.update(struct.pack(">q", env.created_unix_ms))

    h.update(struct.pack(">I", len(env.compressed_deltas)))
    for ch in env.compressed_deltas:
        nb = ch.tensor_name.encode("utf-8")
        h.update(struct.pack(">I", len(nb)))
        h.update(nb)
        h.update(struct.pack(">IIff", ch.total_elements, ch.topk_count, ch.scale_factor, ch.zero_point))
        h.update(struct.pack(">I", len(ch.indices_bytes)))
        h.update(ch.indices_bytes)
        h.update(struct.pack(">I", len(ch.quantized_2bit_values)))
        h.update(ch.quantized_2bit_values)

    h.update(struct.pack(">I", len(env.acked_manifest)))
    for m in env.acked_manifest:
        sb = m.shard_id.encode("utf-8")
        h.update(struct.pack(">I", len(sb)))
        h.update(sb)
        h.update(struct.pack(">QI", m.fencing_token, m.tokens_processed))
        h.update(m.coordinator_sig)

    h.update(struct.pack(">I", len(env.sparse_step_hashes)))
    for c in env.sparse_step_hashes:
        h.update(struct.pack(">Q", c.step_index))
        h.update(c.combined_hash)

    return h.digest()


def sign_envelope(kp: KeyPair, env: dataplane_pb2.SparseLoCoEnvelope) -> dataplane_pb2.SparseLoCoEnvelope:
    """Populate `sender_pub_key` and Ed25519 `sender_sig` on a SparseLoCoEnvelope."""
    env.sender_pub_key = kp.public_key()
    env.sender_peer_id = kp.peer_id()
    env.sender_sig = kp.sign_domain(DOMAIN_SPARSELOCO_ENVELOPE, canonical_envelope_digest(env))
    return env


def verify_envelope_and_manifest(
    env: dataplane_pb2.SparseLoCoEnvelope,
    coordinator_pub_key: bytes,
) -> int:
    """Verify sender Ed25519 signature and every coordinator-acked (shard_id, fencing_token) entry.

    Returns the verified total token count H_i computed strictly from coordinator-signed manifest entries.
    """
    if env.sender_peer_id != env.sender_pub_key.hex():
        raise ValueError("sender_peer_id does not match sender_pub_key")
    if not verify_domain(
        env.sender_pub_key,
        DOMAIN_SPARSELOCO_ENVELOPE,
        canonical_envelope_digest(env),
        env.sender_sig,
    ):
        raise ValueError(f"invalid Ed25519 signature on SparseLoCoEnvelope from {env.sender_peer_id}")

    seen_shards: set[str] = set()
    verified_tokens = 0
    for entry in env.acked_manifest:
        if entry.shard_id in seen_shards:
            raise ValueError(f"duplicate shard {entry.shard_id} in manifest")
        seen_shards.add(entry.shard_id)
        ack_payload = canonical_commit_ack_payload(
            round_id=env.round_id,
            peer_id=env.sender_peer_id,
            shard_id=entry.shard_id,
            fencing_token=entry.fencing_token,
            tokens_processed=entry.tokens_processed,
        )
        if not verify_domain(
            coordinator_pub_key,
            DOMAIN_COMMIT_ACK,
            ack_payload,
            entry.coordinator_sig,
        ):
            raise ValueError(
                f"invalid coordinator CommitAck signature for shard {entry.shard_id} token={entry.fencing_token}"
            )
        verified_tokens += int(entry.tokens_processed)

    if verified_tokens != int(env.total_tokens_processed):
        raise ValueError(
            f"envelope total_tokens_processed ({env.total_tokens_processed}) != verified manifest sum ({verified_tokens})"
        )
    return verified_tokens


@dataclass
class OuterMergeResult:
    master_weights: dict[str, torch.Tensor]
    peer_weights: dict[str, float]
    peer_tokens: dict[str, int]
    total_tokens: int
    raw_outer_norm: float = 0.0
    clipped_outer_norm: float = 0.0


def clip_outer_pseudo_gradient(
    avg_delta: dict[str, torch.Tensor], max_norm: float
) -> tuple[float, float]:
    """Global L2 norm clipping on aggregated outer pseudo-gradient Δ̄ for Nesterov stability."""
    sq_sum = 0.0
    for t in avg_delta.values():
        sq_sum += float(t.double().pow(2).sum().item())
    raw_norm = math.sqrt(sq_sum) if math.isfinite(sq_sum) else float("inf")
    if max_norm > 0.0 and raw_norm > max_norm:
        scale = max_norm / (raw_norm + 1e-6)
        with torch.no_grad():
            for t in avg_delta.values():
                t.mul_(scale)
        return raw_norm, max_norm
    return raw_norm, raw_norm


class OuterNesterovMerger:
    """Standardized FP32 outer Nesterov momentum merger with token-weighted averaging w_i = H_i / Σ H_k
    and global outer pseudo-gradient L2 norm clipping for stability under 5x-10x DyLU step skew."""

    def __init__(
        self,
        initial_master_weights: dict[str, torch.Tensor],
        outer_lr: float = 0.7,
        outer_momentum: float = 0.9,
        max_outer_delta_norm: float = 5.0,
    ) -> None:
        self.outer_lr = outer_lr
        self.outer_momentum = outer_momentum
        self.max_outer_delta_norm = max_outer_delta_norm
        self.master_weights: dict[str, torch.Tensor] = {
            k: v.detach().to(device="cpu", dtype=torch.float32).clone()
            for k, v in initial_master_weights.items()
        }
        self.velocity: dict[str, torch.Tensor] = {
            k: torch.zeros_like(v) for k, v in self.master_weights.items()
        }

    def merge_envelopes(
        self,
        envelopes: list[dataplane_pb2.SparseLoCoEnvelope],
        coordinator_pub_key: bytes,
        expected_round_id: int | None = None,
        expected_expert_group_id: int | None = None,
        expected_base_checkpoint: str | None = None,
    ) -> OuterMergeResult:
        """Verify envelopes + manifests, compute w_i = H_i / Σ H_k, and step outer Nesterov momentum in FP32."""
        if not envelopes:
            raise ValueError("no envelopes provided to outer merge")

        shapes = {k: v.shape for k, v in self.master_weights.items()}
        verified_deltas: list[tuple[str, int, dict[str, torch.Tensor]]] = []
        global_seen_shards: set[str] = set()
        seen_peers: set[str] = set()

        for env in envelopes:
            if expected_round_id is not None and env.round_id != expected_round_id:
                raise ValueError(f"envelope round_id {env.round_id} != expected {expected_round_id}")
            if (
                expected_expert_group_id is not None
                and env.expert_group_id != expected_expert_group_id
            ):
                raise ValueError(
                    f"envelope expert_group_id {env.expert_group_id} != expected {expected_expert_group_id}"
                )
            if (
                expected_base_checkpoint is not None
                and env.base_checkpoint_blake3 != expected_base_checkpoint
            ):
                raise ValueError("envelope base_checkpoint_blake3 mismatch")
            if env.sender_peer_id in seen_peers:
                raise ValueError(f"duplicate envelope from peer {env.sender_peer_id}")
            tokens = verify_envelope_and_manifest(env, coordinator_pub_key)
            if tokens <= 0:
                continue
            for entry in env.acked_manifest:
                if entry.shard_id in global_seen_shards:
                    raise ValueError(
                        f"duplicate shard {entry.shard_id} across peer envelopes (fencing violation)"
                    )
                global_seen_shards.add(entry.shard_id)
            deltas = decompress_chunks(list(env.compressed_deltas), shapes)
            seen_peers.add(env.sender_peer_id)
            verified_deltas.append((env.sender_peer_id, tokens, deltas))

        total_tokens = sum(t for _, t, _ in verified_deltas)
        if total_tokens <= 0:
            raise ValueError("zero verified tokens across envelopes")

        peer_weights: dict[str, float] = {}
        peer_tokens: dict[str, int] = {}
        avg_delta: dict[str, torch.Tensor] = {
            k: torch.zeros_like(v) for k, v in self.master_weights.items()
        }

        for peer_id, tokens, deltas in verified_deltas:
            w_i = tokens / total_tokens
            peer_weights[peer_id] = w_i
            peer_tokens[peer_id] = tokens
            for name, acc in avg_delta.items():
                if name in deltas:
                    acc.add_(deltas[name], alpha=w_i)

        raw_norm, clipped_norm = clip_outer_pseudo_gradient(avg_delta, self.max_outer_delta_norm)

        # Standardized FP32 outer Nesterov momentum update:
        # v <- μ * v + Δ̄ ; θ <- θ - η_outer * (μ * v + Δ̄)
        with torch.no_grad():
            for name, master in self.master_weights.items():
                d = avg_delta[name]
                v = self.velocity[name]
                v.mul_(self.outer_momentum).add_(d)
                nesterov_step = d + self.outer_momentum * v
                master.sub_(nesterov_step, alpha=self.outer_lr)

        return OuterMergeResult(
            master_weights={k: v.clone() for k, v in self.master_weights.items()},
            peer_weights=peer_weights,
            peer_tokens=peer_tokens,
            total_tokens=total_tokens,
            raw_outer_norm=raw_norm,
            clipped_outer_norm=clipped_norm,
        )
