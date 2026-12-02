"""Pluggable Tier 2 inter-stage activation and gradient compressors achieving >90%
payload reduction vs raw FP16 activations over 50 Mbps residential links:

- Mode A (Subspace Projection): Projects activations/gradients onto a deterministic
  low-dimensional orthonormal subspace derived from the round seed + INT8 quantization.
- Mode B (Two-Circuit Shared-PRF Masking): Deterministic shared-PRF coordinate masking
  with ZERO mask-index transmission overhead + INT8 quantization, paired with unmasked
  Tier 1 anchor synchronization.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass

import numpy as np
import torch

from proto import control_pb2, dataplane_pb2


@dataclass(frozen=True)
class CompressionStats:
    raw_fp16_bytes: int
    compressed_bytes: int

    @property
    def reduction_ratio(self) -> float:
        if self.raw_fp16_bytes == 0:
            return 0.0
        return 1.0 - (self.compressed_bytes / self.raw_fp16_bytes)


def _derive_seed_int(round_seed: bytes, pipeline_id: int, tag: str, nonce: int) -> int:
    digest = hashlib.sha256(
        b"dmoe-pipeline-prf-v1:"
        + round_seed
        + struct.pack(">IQ", pipeline_id, nonce)
        + tag.encode("utf-8")
    ).digest()
    return int.from_bytes(digest[:8], "big") & 0x7FFF_FFFF_FFFF_FFFF


def _quantize_int8(tensor: torch.Tensor) -> bytes:
    """Symmetric per-tensor INT8 quantization: 4-byte float32 scale + raw int8 bytes."""
    flat = tensor.detach().to(device="cpu", dtype=torch.float32).contiguous()
    max_abs = float(flat.abs().max().item()) if flat.numel() > 0 else 0.0
    scale = max_abs / 127.0 if max_abs > 1e-12 else 1.0
    q = torch.round(flat / scale).clamp(-127, 127).to(torch.int8).numpy()
    return struct.pack("<f", scale) + q.tobytes()


MAX_DEQUANT_ELEMENTS = 64_000_000


def _validate_tensor_shape(shape: tuple[int, ...], min_dims: int = 2) -> int:
    if len(shape) < min_dims:
        raise ValueError(f"tensor shape {shape} must have at least {min_dims} dimensions")
    total = 1
    for dim in shape:
        if dim <= 0:
            raise ValueError(f"tensor shape {shape} contains non-positive dimension {dim}")
        total *= dim
        if total > MAX_DEQUANT_ELEMENTS:
            raise ValueError(f"tensor element count {total} exceeds limit {MAX_DEQUANT_ELEMENTS}")
    return total


def _dequantize_int8(payload: bytes, shape: tuple[int, ...]) -> torch.Tensor:
    expected_elems = _validate_tensor_shape(shape, min_dims=1)
    if len(payload) != 4 + expected_elems:
        raise ValueError(
            f"INT8 payload length {len(payload)} != expected {4 + expected_elems} for shape {shape}"
        )
    (scale,) = struct.unpack("<f", payload[:4])
    if not math.isfinite(scale):
        raise ValueError("non-finite INT8 dequantization scale")
    q = np.frombuffer(payload[4:], dtype=np.int8)
    arr = (q.astype(np.float32) * np.float32(scale)).reshape(shape)
    if not np.all(np.isfinite(arr)):
        raise ValueError("non-finite values in dequantized INT8 tensor")
    return torch.from_numpy(arr.copy())


class SubspaceProjectionCompressor:
    """Mode A: Deterministic shared-seed low-rank subspace projection + INT8 quantization.

    Both sender and receiver derive the exact same semi-orthogonal basis P ∈ R^{D×r}
    from (round_seed, pipeline_id, nonce), transmitting only the [B, T, r] INT8 coordinates.
    For r <= D/16, payload reduction vs raw FP16 is >= 96%.
    """

    mode = control_pb2.PIPELINE_COMPRESSION_MODE_SUBSPACE

    def __init__(self, round_seed: bytes, pipeline_id: int, rank: int = 8) -> None:
        if rank < 1:
            raise ValueError("rank must be >= 1")
        self.round_seed = round_seed
        self.pipeline_id = pipeline_id
        self.rank = rank
        self._basis_cache: dict[tuple[int, int, int], torch.Tensor] = {}

    def _basis(self, d_model: int, rank: int, nonce: int) -> torch.Tensor:
        key = (d_model, rank, nonce)
        cached = self._basis_cache.get(key)
        if cached is not None:
            return cached
        seed = _derive_seed_int(self.round_seed, self.pipeline_id, f"subspace:{d_model}:{rank}", nonce)
        g = torch.Generator(device="cpu").manual_seed(seed)
        mat = torch.randn((d_model, rank), generator=g, dtype=torch.float32)
        # QR orthogonalization guarantees P^T P = I_r (isometric subspace projection).
        q, _ = torch.linalg.qr(mat, mode="reduced")
        # Scale by sqrt(D / r) so E[||X P P^T||^2] preserves activation variance!
        basis = q * math.sqrt(d_model / rank)
        if len(self._basis_cache) > 64:
            self._basis_cache.clear()
        self._basis_cache[key] = basis
        return basis

    def compress(
        self,
        tensor: torch.Tensor,
        round_id: int,
        micro_batch_id: int,
        src_stage: int,
        dst_stage: int,
        direction: int,
        nonce: int,
    ) -> tuple[dataplane_pb2.PipelineFrame, CompressionStats]:
        orig_shape = tuple(int(d) for d in tensor.shape)
        d_model = orig_shape[-1]
        r = min(self.rank, d_model)
        basis = self._basis(d_model, r, nonce).to(device=tensor.device, dtype=torch.float32)

        projected = torch.matmul(tensor.detach().float(), basis)
        payload = _quantize_int8(projected)
        raw_fp16_bytes = tensor.numel() * 2

        frame = dataplane_pb2.PipelineFrame(
            round_id=round_id,
            pipeline_id=self.pipeline_id,
            micro_batch_id=micro_batch_id,
            src_stage=src_stage,
            dst_stage=dst_stage,
            direction=direction,
            compression_mode=self.mode,
            original_shape=list(orig_shape),
            dtype="fp32",
            compressed_rank=r,
            prf_seed_nonce=nonce,
            payload=payload,
        )
        return frame, CompressionStats(
            raw_fp16_bytes=raw_fp16_bytes,
            compressed_bytes=len(payload),
        )

    def decompress(
        self, frame: dataplane_pb2.PipelineFrame, device: torch.device | str = "cpu"
    ) -> torch.Tensor:
        orig_shape = tuple(int(d) for d in frame.original_shape)
        _validate_tensor_shape(orig_shape, min_dims=2)
        d_model = orig_shape[-1]
        r = int(frame.compressed_rank)
        if r < 1 or r > d_model:
            raise ValueError(f"invalid subspace compressed_rank {r} for d_model {d_model}")
        proj_shape = (*orig_shape[:-1], r)
        projected = _dequantize_int8(frame.payload, proj_shape).to(device=device)
        basis = self._basis(d_model, r, int(frame.prf_seed_nonce)).to(device=device)
        # Reconstruct in R^D via P^T (scaled by r / D so P_scaled @ P_scaled^T = I on subspace).
        reconstructed = torch.matmul(projected, basis.transpose(0, 1)) * (r / d_model)
        return reconstructed


class SharedPRFMaskCompressor:
    """Mode B: Two-Circuit Deterministic Shared-PRF Activation Masking (zero index overhead).

    Both sender and receiver derive the identical k-coordinate subset mask from the shared
    round seed + PRF nonce, transmitting ONLY the packed INT8 values for active coordinates
    (ZERO index bytes). At keep_ratio=0.10 + INT8, payload reduction vs raw FP16 is ~95%.
    """

    mode = control_pb2.PIPELINE_COMPRESSION_MODE_SHARED_PRF

    def __init__(
        self, round_seed: bytes, pipeline_id: int, keep_ratio: float = 0.10
    ) -> None:
        if not (0.0 < keep_ratio <= 1.0):
            raise ValueError("keep_ratio must be in (0, 1]")
        self.round_seed = round_seed
        self.pipeline_id = pipeline_id
        self.keep_ratio = keep_ratio

    def _active_indices(self, d_model: int, k: int, nonce: int) -> torch.Tensor:
        seed = _derive_seed_int(self.round_seed, self.pipeline_id, f"prf-mask:{d_model}:{k}", nonce)
        g = torch.Generator(device="cpu").manual_seed(seed)
        perm = torch.randperm(d_model, generator=g)
        return perm[:k].sort().values

    def compress(
        self,
        tensor: torch.Tensor,
        round_id: int,
        micro_batch_id: int,
        src_stage: int,
        dst_stage: int,
        direction: int,
        nonce: int,
    ) -> tuple[dataplane_pb2.PipelineFrame, CompressionStats]:
        orig_shape = tuple(int(d) for d in tensor.shape)
        d_model = orig_shape[-1]
        k = max(1, min(d_model, int(math.ceil(d_model * self.keep_ratio))))
        idx = self._active_indices(d_model, k, nonce).to(device=tensor.device)

        masked_vals = torch.index_select(tensor.detach().float(), dim=-1, index=idx)
        payload = _quantize_int8(masked_vals)
        raw_fp16_bytes = tensor.numel() * 2

        frame = dataplane_pb2.PipelineFrame(
            round_id=round_id,
            pipeline_id=self.pipeline_id,
            micro_batch_id=micro_batch_id,
            src_stage=src_stage,
            dst_stage=dst_stage,
            direction=direction,
            compression_mode=self.mode,
            original_shape=list(orig_shape),
            dtype="fp32",
            compressed_rank=k,
            prf_seed_nonce=nonce,
            payload=payload,
        )
        return frame, CompressionStats(
            raw_fp16_bytes=raw_fp16_bytes,
            compressed_bytes=len(payload),
        )

    def decompress(
        self, frame: dataplane_pb2.PipelineFrame, device: torch.device | str = "cpu"
    ) -> torch.Tensor:
        orig_shape = tuple(int(d) for d in frame.original_shape)
        _validate_tensor_shape(orig_shape, min_dims=2)
        d_model = orig_shape[-1]
        k = int(frame.compressed_rank)
        if k < 1 or k > d_model:
            raise ValueError(f"invalid PRF compressed_rank {k} for d_model {d_model}")
        masked_shape = (*orig_shape[:-1], k)
        vals = _dequantize_int8(frame.payload, masked_shape).to(device=device)
        idx = self._active_indices(d_model, k, int(frame.prf_seed_nonce)).to(device=device)

        out = torch.zeros(orig_shape, device=device, dtype=torch.float32)
        # Unbiased scaling by D/k preserves expected activation magnitude across masked coordinates.
        scale_up = d_model / float(k)
        out.index_copy_(dim=-1, index=idx, source=vals * scale_up)
        return out


def two_circuit_anchor_sync(
    tier2_state: dict[str, torch.Tensor],
    tier1_anchor_state: dict[str, torch.Tensor],
    anchor_weight: float = 0.5,
) -> dict[str, torch.Tensor]:
    """Blend unmasked Tier 1 anchor weights with masked Tier 2 pipeline weights at round close."""
    if not (0.0 <= anchor_weight <= 1.0):
        raise ValueError("anchor_weight must be in [0, 1]")
    merged: dict[str, torch.Tensor] = {}
    for name in tier2_state:
        t2 = tier2_state[name].detach().float().cpu()
        if name in tier1_anchor_state:
            t1 = tier1_anchor_state[name].detach().float().cpu()
            merged[name] = (1.0 - anchor_weight) * t2 + anchor_weight * t1
        else:
            merged[name] = t2.clone()
    return merged
