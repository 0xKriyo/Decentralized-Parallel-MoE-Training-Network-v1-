"""Tier 3 stateless rollout / synthetic data generator with TOPLOC polynomial
activation fingerprint proofs and instant Tier 2 survivor spillover runner.
"""

from __future__ import annotations

import hashlib
import struct
import threading
import time
from dataclasses import dataclass

import numpy as np
import torch

from crypto import DOMAIN_TOPLOC_PROOF, KeyPair, verify_domain
from model.moe import FineGrainedMoEModel
from proto import dataplane_pb2


def compute_toploc_polynomial_fingerprint(
    hidden_states: torch.Tensor,
    top_k: int = 8,
    poly_degree: int = 4,
) -> tuple[list[int], list[bytes]]:
    """Compute a compact TOPLOC-style polynomial activation fingerprint over top-k features.

    Selects the top-k highest-magnitude activation dimensions across the chunk and
    fits a low-degree polynomial (Legendre/Chebyshev-normalized power basis over token
    positions) to each top-k trajectory, encoding coefficients in compact float32 bytes.
    """
    # hidden_states: [batch, seq_len, d_model] -> flatten to [tokens, d_model]
    h = hidden_states.detach().to(device="cpu", dtype=torch.float32)
    flat = h.reshape(-1, h.shape[-1])
    n_tokens, d_model = flat.shape
    k = min(top_k, d_model)

    col_energy = flat.abs().mean(dim=0)
    _, topk_idx = torch.topk(col_energy, k=k, largest=True, sorted=True)
    indices = [int(i) for i in topk_idx.tolist()]

    # Normalized token coordinates t ∈ [-1, 1]
    t = np.linspace(-1.0, 1.0, num=max(2, n_tokens), dtype=np.float64)
    if n_tokens == 1:
        t = np.array([0.0], dtype=np.float64)
    deg = min(poly_degree, max(0, n_tokens - 1))

    # Vandermonde least-squares fit per top-k coordinate
    vander = np.vander(t, N=deg + 1, increasing=True)
    pinv = np.linalg.pinv(vander)

    selected = flat[:, topk_idx].numpy().astype(np.float64)  # [n_tokens, k]
    coeffs = pinv @ selected  # [deg + 1, k]

    packed_coeffs: list[bytes] = []
    for col in range(k):
        c_f32 = coeffs[:, col].astype("<f4")
        packed_coeffs.append(c_f32.tobytes())
    return indices, packed_coeffs


def canonical_toploc_payload(proof: dataplane_pb2.TOPLOCProof) -> bytes:
    """Deterministically serialize TOPLOCProof fields for Ed25519 signing/verification."""
    h = hashlib.sha256()
    h.update(b"dmoe-toploc-proof-v1:")
    h.update(struct.pack(">Q", proof.round_id))
    for s in (proof.worker_peer_id, proof.task_id, proof.model_checkpoint_blake3, proof.gpu_arch):
        b = s.encode("utf-8")
        h.update(struct.pack(">I", len(b)))
        h.update(b)
    h.update(struct.pack(">II", proof.chunk_index, proof.token_count))
    h.update(struct.pack(">I", len(proof.topk_indices)))
    for idx in proof.topk_indices:
        h.update(struct.pack(">I", idx))
    h.update(struct.pack(">I", len(proof.poly_coefficients)))
    for coef in proof.poly_coefficients:
        h.update(struct.pack(">I", len(coef)))
        h.update(coef)
    return h.digest()


def verify_toploc_signature(proof: dataplane_pb2.TOPLOCProof) -> bool:
    """Verify the worker Ed25519 signature on a TOPLOCProof."""
    if proof.worker_peer_id != proof.worker_pub_key.hex():
        return False
    return verify_domain(
        proof.worker_pub_key,
        DOMAIN_TOPLOC_PROOF,
        canonical_toploc_payload(proof),
        proof.worker_sig,
    )


@dataclass
class Tier3SpilloverResult:
    peer_id: str
    round_id: int
    tasks_completed: int
    tokens_generated: int
    proofs: list[dataplane_pb2.TOPLOCProof]


class Tier3StatelessWorker:
    """Executes stateless synthetic rollout generation + TOPLOC proof emission.

    Used both for permanent/probation Tier 3 workers AND for surviving Tier 2 pipeline
    peers immediately after a mid-round stage crash so zero wall-clock time is wasted.
    """

    def __init__(
        self,
        keypair: KeyPair,
        model: FineGrainedMoEModel,
        checkpoint_blake3: str = "blake3:tier3",
        gpu_arch: str = "cpu",
        device: torch.device | str = "cpu",
    ) -> None:
        self.keypair = keypair
        self.model = model
        self.checkpoint_blake3 = checkpoint_blake3
        self.gpu_arch = gpu_arch
        self.device = torch.device(device)

    @torch.no_grad()
    def run_until(
        self,
        round_id: int,
        deadline_monotonic: float,
        prompt_len: int = 8,
        gen_tokens: int = 8,
        max_tasks: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> Tier3SpilloverResult:
        """Execute stateless rollout tasks until `deadline_monotonic`, emitting signed TOPLOC proofs."""
        self.model.eval()
        proofs: list[dataplane_pb2.TOPLOCProof] = []
        tasks_completed = 0
        total_tokens = 0
        vocab = self.model.cfg.vocab_size

        while time.monotonic() < deadline_monotonic:
            if stop_event is not None and stop_event.is_set():
                break
            if max_tasks is not None and tasks_completed >= max_tasks:
                break
            task_id = f"spillover-r{round_id}-{self.keypair.peer_id()[:8]}-{tasks_completed}"
            seed = int.from_bytes(
                hashlib.sha256(task_id.encode("utf-8")).digest()[:8], "big"
            ) & 0x7FFF_FFFF_FFFF_FFFF
            g = torch.Generator(device="cpu").manual_seed(seed)
            tokens = torch.randint(0, vocab, (1, prompt_len), generator=g, device="cpu").to(self.device)

            # Autoregressive rollout generation collecting final hidden activations for TOPLOC.
            last_hidden = None
            for _ in range(gen_tokens):
                if tokens.shape[1] >= self.model.cfg.max_seq_len:
                    break
                hidden = self.model.embed(tokens)
                hidden, _ = self.model.forward_layers(hidden, 0, len(self.model.layers))
                last_hidden = hidden
                logits = self.model.project_head(hidden[:, -1:, :])
                next_tok = logits.argmax(dim=-1)
                tokens = torch.cat([tokens, next_tok], dim=1)

            assert last_hidden is not None
            topk_indices, poly_coeffs = compute_toploc_polynomial_fingerprint(last_hidden)

            proof = dataplane_pb2.TOPLOCProof(
                round_id=round_id,
                worker_peer_id=self.keypair.peer_id(),
                worker_pub_key=self.keypair.public_key(),
                task_id=task_id,
                chunk_index=tasks_completed,
                token_count=int(tokens.shape[1]),
                topk_indices=topk_indices,
                poly_coefficients=poly_coeffs,
                model_checkpoint_blake3=self.checkpoint_blake3,
                gpu_arch=self.gpu_arch,
            )
            proof.worker_sig = self.keypair.sign_domain(
                DOMAIN_TOPLOC_PROOF, canonical_toploc_payload(proof)
            )
            proofs.append(proof)
            tasks_completed += 1
            total_tokens += int(tokens.shape[1])

        return Tier3SpilloverResult(
            peer_id=self.keypair.peer_id(),
            round_id=round_id,
            tasks_completed=tasks_completed,
            tokens_generated=total_tokens,
            proofs=proofs,
        )
