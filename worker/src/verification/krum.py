"""Outer Byzantine defense: Multi-Krum vector filtering + coordinate-wise Trimmed Mean
wrapped around verified SparseLoCoEnvelope ingestion and standardized FP32 outer Nesterov merge.
"""

from __future__ import annotations

from dataclasses import dataclass

import torch

from proto import dataplane_pb2
from training.sparseloco import (
    OuterMergeResult,
    clip_outer_pseudo_gradient,
    decompress_chunks,
    verify_envelope_and_manifest,
)


@dataclass
class MultiKrumSelection:
    selected_indices: list[int]
    rejected_indices: list[int]
    krum_scores: dict[int, float]


def flatten_delta_dict(
    deltas: dict[str, torch.Tensor], ordered_keys: list[str]
) -> torch.Tensor:
    """Flatten a parameter delta dictionary into a single contiguous FP32 1D vector."""
    parts: list[torch.Tensor] = []
    for k in ordered_keys:
        if k not in deltas:
            raise ValueError(f"missing required parameter delta tensor {k!r}")
        t = deltas[k].detach().to(device="cpu", dtype=torch.float32).reshape(-1)
        if not torch.isfinite(t).all():
            raise ValueError(f"non-finite values in parameter delta tensor {k!r}")
        parts.append(t)
    return torch.cat(parts, dim=0)


def multi_krum_select(
    vectors: list[torch.Tensor],
    num_byzantine: int,
    num_select: int | None = None,
) -> MultiKrumSelection:
    """Blanchard et al. Multi-Krum peer selection over flattened pseudo-gradient vectors.

    For `n` peers and `f = num_byzantine` tolerated attackers:
    - Any vector containing `NaN`/`Inf` is rejected up-front so it can NEVER poison
      pairwise `torch.cdist` distances or break Python sorting for honest peers.
    - Each finite peer's Krum score is the sum of squared L2 distances to its
      `k = max(1, n_valid - f_eff - 2)` nearest finite neighbors.
    - Selects the `m = num_select` (default `max(1, n - f)`) finite peers with the lowest
      Krum scores, mathematically excluding inverted or high-magnitude Byzantine gradients.
    """
    n = len(vectors)
    if n == 0:
        raise ValueError("multi_krum_select requires at least 1 vector")

    valid_indices: list[int] = []
    invalid_indices: list[int] = []
    scores: dict[int, float] = {}
    for i, v in enumerate(vectors):
        if torch.isfinite(v).all():
            valid_indices.append(i)
        else:
            invalid_indices.append(i)
            scores[i] = float("inf")

    if not valid_indices:
        raise ValueError("all candidate vectors contain non-finite values")

    n_valid = len(valid_indices)
    remaining_byz = max(0, num_byzantine - len(invalid_indices))
    default_m = max(1, n - num_byzantine)
    m = num_select if num_select is not None else default_m
    m = max(1, min(n_valid, m))

    if remaining_byz <= 0 or n_valid <= 2:
        for orig_idx in valid_indices:
            scores[orig_idx] = 0.0
        selected = sorted(valid_indices[:m])
        rejected = sorted(invalid_indices + valid_indices[m:])
        return MultiKrumSelection(
            selected_indices=selected,
            rejected_indices=rejected,
            krum_scores=scores,
        )

    k_neighbors = max(1, min(n_valid - 1, n_valid - remaining_byz - 2))

    # Stack [n_valid, D] in float64 for numerically stable pairwise squared Euclidean distances.
    mat = torch.stack(
        [vectors[i].detach().to(device="cpu", dtype=torch.float64) for i in valid_indices],
        dim=0,
    )
    dist_sq = torch.cdist(mat, mat, p=2.0).pow(2)

    for local_i, orig_i in enumerate(valid_indices):
        row = dist_sq[local_i].clone()
        row[local_i] = float("inf")
        nearest, _ = torch.topk(row, k=k_neighbors, largest=False)
        s = float(nearest.sum().item())
        scores[orig_i] = s if torch.isfinite(torch.tensor(s)).item() else float("inf")

    ranked_valid = sorted(valid_indices, key=lambda idx: (scores[idx], idx))
    selected = sorted(ranked_valid[:m])
    rejected = sorted(invalid_indices + ranked_valid[m:])
    return MultiKrumSelection(
        selected_indices=selected,
        rejected_indices=rejected,
        krum_scores=scores,
    )


def coordinate_wise_trimmed_mean(
    delta_dicts: list[dict[str, torch.Tensor]],
    weights: list[float] | None = None,
    trim_count: int = 1,
) -> dict[str, torch.Tensor]:
    """Coordinate-wise trimmed mean across surviving peer delta dicts in standardized FP32.

    When `len(delta_dicts) > 2 * trim_count`, drops the `trim_count` smallest and `trim_count`
    largest values per coordinate and computes the (optionally token-weighted) mean of the
    remaining middle coordinates. Falls back to token-weighted mean if too few peers remain.
    """
    if not delta_dicts:
        raise ValueError("coordinate_wise_trimmed_mean requires at least 1 delta dict")
    n = len(delta_dicts)
    if weights is None:
        w = torch.full((n,), 1.0 / n, dtype=torch.float32)
    else:
        w_raw = torch.tensor(weights, dtype=torch.float32)
        w = w_raw / w_raw.sum().clamp_min(1e-12)

    keys = sorted(delta_dicts[0].keys())
    out: dict[str, torch.Tensor] = {}

    effective_trim = trim_count if (trim_count > 0 and n > 2 * trim_count) else 0

    for k in keys:
        stacked = torch.stack(
            [d[k].detach().to(device="cpu", dtype=torch.float32) for d in delta_dicts],
            dim=0,
        )  # [n, *shape]
        if effective_trim == 0:
            view_shape = (n,) + (1,) * (stacked.ndim - 1)
            out[k] = (stacked * w.view(view_shape)).sum(dim=0)
        else:
            sorted_vals, sort_idx = torch.sort(stacked, dim=0)
            mid_vals = sorted_vals[effective_trim : n - effective_trim]
            mid_idx = sort_idx[effective_trim : n - effective_trim]
            mid_w = w[mid_idx]
            mid_w = mid_w / mid_w.sum(dim=0, keepdim=True).clamp_min(1e-12)
            out[k] = (mid_vals * mid_w).sum(dim=0)
    return out


@dataclass
class ByzantineMergeReport:
    merge_result: OuterMergeResult
    accepted_peer_ids: list[str]
    rejected_peer_ids: list[str]
    krum_scores: dict[str, float]


class ByzantineOuterMerger:
    """Byzantine-resilient outer merger combining:
    1. Ed25519 envelope + coordinator-signed `(shard_id, fencing_token)` manifest verification
    2. Multi-Krum vector outlier rejection
    3. Coordinate-wise Trimmed Mean (token-weighted over survivors)
    4. Standardized FP32 outer Nesterov momentum update
    """

    def __init__(
        self,
        initial_master_weights: dict[str, torch.Tensor],
        outer_lr: float = 0.7,
        outer_momentum: float = 0.9,
        num_byzantine: int = 1,
        trim_count: int = 1,
        max_outer_delta_norm: float = 5.0,
    ) -> None:
        self.outer_lr = outer_lr
        self.outer_momentum = outer_momentum
        self.num_byzantine = num_byzantine
        self.trim_count = trim_count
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
        drop_invalid: bool = True,
    ) -> ByzantineMergeReport:
        if not envelopes:
            raise ValueError("no envelopes provided")

        ordered_keys = sorted(self.master_weights.keys())
        shapes = {k: self.master_weights[k].shape for k in ordered_keys}

        verified_peers: list[tuple[str, int, dict[str, torch.Tensor]]] = []
        dropped_peer_ids: list[str] = []
        global_seen_shards: set[str] = set()
        seen_peers: set[str] = set()

        for env in envelopes:
            peer_id = env.sender_peer_id or "<unknown>"
            try:
                if expected_round_id is not None and env.round_id != expected_round_id:
                    raise ValueError(
                        f"envelope round_id {env.round_id} != expected {expected_round_id}"
                    )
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
                if peer_id in seen_peers:
                    raise ValueError(f"duplicate envelope from peer {peer_id} (Sybil vote split)")

                tokens = verify_envelope_and_manifest(env, coordinator_pub_key)
                if tokens <= 0:
                    continue

                env_shards = [entry.shard_id for entry in env.acked_manifest]
                for sid in env_shards:
                    if sid in global_seen_shards:
                        raise ValueError(f"duplicate shard {sid} across peer envelopes")

                deltas = decompress_chunks(list(env.compressed_deltas), shapes)
                # Ensure all expected tensors are present and finite before accepting the peer.
                _ = flatten_delta_dict(deltas, ordered_keys)

                global_seen_shards.update(env_shards)
                seen_peers.add(peer_id)
                verified_peers.append((peer_id, tokens, deltas))
            except ValueError:
                if not drop_invalid:
                    raise
                dropped_peer_ids.append(peer_id)

        if not verified_peers:
            raise ValueError("no valid peer envelopes with >0 verified tokens")

        flat_vecs = [flatten_delta_dict(d, ordered_keys) for _, _, d in verified_peers]
        effective_byz = max(0, self.num_byzantine - len(dropped_peer_ids))
        mk = multi_krum_select(flat_vecs, num_byzantine=effective_byz)

        accepted_ids = [verified_peers[i][0] for i in mk.selected_indices]
        rejected_ids = [verified_peers[i][0] for i in mk.rejected_indices] + dropped_peer_ids
        score_by_peer = {verified_peers[i][0]: mk.krum_scores[i] for i in range(len(verified_peers))}
        for pid in dropped_peer_ids:
            score_by_peer.setdefault(pid, float("inf"))

        surviving_deltas = [verified_peers[i][2] for i in mk.selected_indices]
        surviving_tokens = [verified_peers[i][1] for i in mk.selected_indices]
        total_tokens = sum(surviving_tokens)
        weights = [t / total_tokens for t in surviving_tokens]

        avg_delta = coordinate_wise_trimmed_mean(
            surviving_deltas,
            weights=weights,
            trim_count=self.trim_count,
        )

        raw_norm, clipped_norm = clip_outer_pseudo_gradient(avg_delta, self.max_outer_delta_norm)

        # Standardized FP32 outer Nesterov momentum update
        with torch.no_grad():
            for name, master in self.master_weights.items():
                d = avg_delta[name]
                v = self.velocity[name]
                v.mul_(self.outer_momentum).add_(d)
                nesterov_step = d + self.outer_momentum * v
                master.sub_(nesterov_step, alpha=self.outer_lr)

        peer_weights = {
            verified_peers[i][0]: verified_peers[i][1] / total_tokens
            for i in mk.selected_indices
        }
        peer_tokens = {
            verified_peers[i][0]: verified_peers[i][1]
            for i in mk.selected_indices
        }
        return ByzantineMergeReport(
            merge_result=OuterMergeResult(
                master_weights={k: v.clone() for k, v in self.master_weights.items()},
                peer_weights=peer_weights,
                peer_tokens=peer_tokens,
                total_tokens=total_tokens,
                raw_outer_norm=raw_norm,
                clipped_outer_norm=clipped_norm,
            ),
            accepted_peer_ids=accepted_ids,
            rejected_peer_ids=rejected_ids,
            krum_scores=score_by_peer,
        )
