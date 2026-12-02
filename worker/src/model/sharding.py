"""Deterministic safetensors checkpoint serialization, shard partitioning for
dag-swarm, and 50-step sparse state hash commitments for replay auditing.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import threading

import torch
from safetensors.torch import load_file, save_file

from proto import dataplane_pb2


def save_deterministic_safetensors(
    state_dict: dict[str, torch.Tensor],
    output_path: str | pathlib.Path,
    dtype: torch.dtype | None = torch.float32,
    metadata: dict[str, str] | None = None,
) -> str:
    """Write a deterministic safetensors file sorted by tensor name and return its SHA-256 hex digest.

    Standardizing key order, contiguity, and CPU layout guarantees identical file bytes
    across runs so `dag-swarm` produces reproducible BLAKE3 Merkle DAG roots.
    """
    out = pathlib.Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    ordered: dict[str, torch.Tensor] = {}
    for name in sorted(state_dict.keys()):
        t = state_dict[name].detach().cpu()
        if dtype is not None and t.is_floating_point():
            t = t.to(dtype=dtype)
        ordered[name] = t.contiguous()

    ordered_meta = (
        {k: str(metadata[k]) for k in sorted(metadata.keys())}
        if metadata
        else {"format": "dmoe-v1"}
    )
    tmp_path = out.parent / f".tmp-{os.getpid()}-{threading.get_ident()}-{out.name}"
    try:
        save_file(ordered, str(tmp_path), metadata=ordered_meta)
        with open(tmp_path, "rb") as f:
            os.fsync(f.fileno())
        os.replace(tmp_path, out)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return hashlib.sha256(out.read_bytes()).hexdigest()


def load_deterministic_safetensors(
    path: str | pathlib.Path,
    device: str | torch.device = "cpu",
) -> dict[str, torch.Tensor]:
    """Load tensors from a safetensors shard onto the target device."""
    return load_file(str(path), device=str(device))


def partition_stage_shards(
    state_dict: dict[str, torch.Tensor],
    n_layers: int,
    num_stages: int = 4,
) -> dict[int, dict[str, torch.Tensor]]:
    """Partition a FineGrainedMoEModel state_dict into `num_stages` contiguous pipeline stage shards."""
    if num_stages < 1 or n_layers < num_stages:
        raise ValueError(f"cannot partition {n_layers} layers across {num_stages} stages")

    base = n_layers // num_stages
    rem = n_layers % num_stages
    layer_to_stage: dict[int, int] = {}
    cursor = 0
    for st in range(num_stages):
        count = base + (1 if st < rem else 0)
        for _ in range(count):
            layer_to_stage[cursor] = st
            cursor += 1

    shards: dict[int, dict[str, torch.Tensor]] = {st: {} for st in range(num_stages)}
    for name in sorted(state_dict.keys()):
        if name.startswith(("tok_emb.", "pos_emb.")):
            shards[0][name] = state_dict[name]
        elif name.startswith(("final_norm.", "lm_head.")):
            shards[num_stages - 1][name] = state_dict[name]
        elif name.startswith("layers."):
            layer_idx = int(name.split(".")[1])
            shards[layer_to_stage[layer_idx]][name] = state_dict[name]
        else:
            shards[0][name] = state_dict[name]
    return shards


def compute_step_commitment(
    step_index: int,
    params: dict[str, torch.Tensor],
    rng_state: bytes | None = None,
) -> dataplane_pb2.SparseStepCommitment:
    """Compute a deterministic SHA-256 sparse step commitment over local FP32 parameters + RNG state."""
    param_hasher = hashlib.sha256()
    for name in sorted(params.keys()):
        t = params[name].detach().to(device="cpu", dtype=torch.float32).contiguous()
        name_bytes = name.encode("utf-8")
        param_hasher.update(struct.pack(">I", len(name_bytes)))
        param_hasher.update(name_bytes)
        param_hasher.update(struct.pack(">I", t.ndim))
        for dim in t.shape:
            param_hasher.update(struct.pack(">Q", dim))
        raw = t.numpy().tobytes()
        param_hasher.update(struct.pack(">Q", len(raw)))
        param_hasher.update(raw)
    param_digest = param_hasher.digest()

    if rng_state is None:
        rng_state = torch.get_rng_state().numpy().tobytes()
    rng_digest = hashlib.sha256(rng_state).digest()

    combined = hashlib.sha256(
        b"dmoe-step-commit-v1:"
        + struct.pack(">Q", step_index)
        + param_digest
        + rng_digest
    ).digest()

    return dataplane_pb2.SparseStepCommitment(
        step_index=step_index,
        param_shard_sha256=param_digest,
        rng_state_sha256=rng_digest,
        combined_hash=combined,
    )


def save_sharded_checkpoint_manifest(
    state_dict: dict[str, torch.Tensor],
    output_dir: str | pathlib.Path,
    n_layers: int,
    num_stages: int = 4,
) -> dict[str, object]:
    """Save deterministic per-stage safetensors shards and a manifest JSON for `dag-swarm`."""
    out_dir = pathlib.Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    shards = partition_stage_shards(state_dict, n_layers=n_layers, num_stages=num_stages)
    manifest_shards: list[dict[str, object]] = []
    for st in range(num_stages):
        fname = f"stage_{st:02d}.safetensors"
        digest = save_deterministic_safetensors(shards[st], out_dir / fname)
        manifest_shards.append(
            {
                "stage": st,
                "file": fname,
                "sha256": digest,
                "tensors": sorted(shards[st].keys()),
            }
        )
    manifest = {"version": 1, "num_stages": num_stages, "shards": manifest_shards}
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest
