"""Phase 6 acceptance tests:
1. 2 malicious peers submitting inverted/random gradients into a 6-peer expert group
   are clipped by Multi-Krum + Trimmed Mean with negligible loss degradation.
2. Stealthy low-magnitude poisoning peer is caught by ReplayAuditor, bisected to the
   exact tampered step (step 27 of 50), and emits a verified ReplayAuditVerdict.
3. Simulated cross-GPU IEEE-754 ULP rounding noise injected into an honest worker
   produces ZERO false positives.
4. Tier 3 TOPLOC spot-checking accepts honest rollouts (with minor cross-GPU epsilon)
   and rejects forged/lazy fingerprints.
"""

from __future__ import annotations

import time

import numpy as np
import torch

from crypto import DOMAIN_COMMIT_ACK, KeyPair, canonical_commit_ack_payload
from model import FineGrainedMoEModel, MoEConfig
from pipeline import Tier3StatelessWorker
from proto import control_pb2, dataplane_pb2
from training import (
    OuterNesterovMerger,
    SparseLoCoCompressor,
    StagedZeROOffloadAdamW,
    sign_envelope,
)
from verification import (
    ByzantineOuterMerger,
    PeerAuditProfile,
    ReplayAuditor,
    record_worker_segment,
    select_replay_audits,
    select_toploc_spot_checks,
    verify_audit_verdict_signature,
    verify_toploc_proof,
)


def _batch_loader(vocab: int = 48, seq_len: int = 16, batch_size: int = 4):
    def load(offset: int, _tokens: int) -> tuple[torch.Tensor, torch.Tensor]:
        g = torch.Generator().manual_seed(777 + int(offset))
        starts = torch.randint(0, vocab, (batch_size, 1), generator=g)
        strides = torch.randint(1, 4, (batch_size, 1), generator=g)
        steps = torch.arange(seq_len + 1).unsqueeze(0)
        seq = (starts + steps * strides) % vocab
        return seq[:, :-1].long(), seq[:, 1:].long()

    return load


@torch.no_grad()
def _eval_loss(cfg: MoEConfig, weights: dict[str, torch.Tensor], loader) -> float:
    m = FineGrainedMoEModel(cfg)
    m.load_state_dict(weights)
    m.eval()
    total = 0.0
    for i in range(6):
        x, y = loader(500_000 + i * 64, 64)
        _, loss, _ = m(x, targets=y)
        assert loss is not None
        total += float(loss.item())
    return total / 6.0


def _make_signed_envelope(
    peer_kp: KeyPair,
    coord_kp: KeyPair,
    round_id: int,
    shard_tag: str,
    tokens: int,
    init_weights: dict[str, torch.Tensor],
    final_weights: dict[str, torch.Tensor],
) -> dataplane_pb2.SparseLoCoEnvelope:
    comp = SparseLoCoCompressor(topk_ratio=0.5)
    chunks = comp.compress_pseudo_gradients(init_weights, final_weights)
    ack_payload = canonical_commit_ack_payload(
        round_id=round_id,
        peer_id=peer_kp.peer_id(),
        shard_id=shard_tag,
        fencing_token=1,
        tokens_processed=tokens,
    )
    coord_sig = coord_kp.sign_domain(DOMAIN_COMMIT_ACK, ack_payload)
    env = dataplane_pb2.SparseLoCoEnvelope(
        round_id=round_id,
        expert_group_id=1,
        sender_peer_id=peer_kp.peer_id(),
        sender_pub_key=peer_kp.public_key(),
        total_tokens_processed=tokens,
        inner_steps=15,
        compressed_deltas=chunks,
        acked_manifest=[
            dataplane_pb2.AckedShardManifestEntry(
                shard_id=shard_tag,
                fencing_token=1,
                tokens_processed=tokens,
                coordinator_sig=coord_sig,
            )
        ],
        created_unix_ms=int(time.time() * 1000),
    )
    return sign_envelope(peer_kp, env)


def test_phase6_multi_krum_clips_2_byzantine_in_6_peer_group() -> None:
    """Acceptance Criterion 1: 2 Byzantine peers (inverted & random gradients) in a 6-peer
    expert group are clipped by Multi-Krum + Trimmed Mean with negligible loss degradation.
    """
    torch.manual_seed(42)
    cfg = MoEConfig(
        vocab_size=48,
        d_model=48,
        n_heads=4,
        n_layers=2,
        num_experts=4,
        top_k=2,
        expert_hidden_dim=48,
        max_seq_len=16,
    )
    loader = _batch_loader(vocab=48)
    init_model = FineGrainedMoEModel(cfg)
    init_weights = {k: v.detach().cpu().float().clone() for k, v in init_model.state_dict().items()}
    init_loss = _eval_loss(cfg, init_weights, loader)

    coord_kp = KeyPair.generate()
    honest_kps = [KeyPair.generate() for _ in range(4)]
    byz_inverted_kp = KeyPair.generate()
    byz_random_kp = KeyPair.generate()

    # Train 4 honest peers for 20 inner steps on distinct micro-shards.
    honest_finals: list[dict[str, torch.Tensor]] = []
    honest_envelopes: list[dataplane_pb2.SparseLoCoEnvelope] = []
    for i, kp in enumerate(honest_kps):
        m = FineGrainedMoEModel(cfg)
        opt = StagedZeROOffloadAdamW(m, lr=5e-3, offload_to_cpu=True)
        opt.load_master_weights(init_weights)
        for step in range(20):
            x, y = loader(i * 1000 + step * 64, 64)
            m.zero_grad(set_to_none=True)
            _, loss, _ = m(x, targets=y)
            assert loss is not None
            loss.backward()
            opt.stage_gradients_from_model()
            opt.commit_staged_step()
        final_w = opt.snapshot_master_weights_cpu()
        honest_finals.append(final_w)
        honest_envelopes.append(
            _make_signed_envelope(kp, coord_kp, 1, f"shard-honest-{i}", 1280, init_weights, final_w)
        )

    # Malicious Peer 1: Inverted gradient attack (-10x honest delta -> final_w = w0 + 10*(w0 - wh))
    inv_final = {
        k: init_weights[k] + 10.0 * (init_weights[k] - honest_finals[0][k])
        for k in init_weights
    }
    env_inv = _make_signed_envelope(
        byz_inverted_kp, coord_kp, 1, "shard-byz-inv", 1280, init_weights, inv_final
    )

    # Malicious Peer 2: High-magnitude random gradient poisoning
    g_rand = torch.Generator().manual_seed(666)
    rand_final = {
        k: init_weights[k] + 0.5 * torch.randn(init_weights[k].shape, generator=g_rand)
        for k in init_weights
    }
    env_rand = _make_signed_envelope(
        byz_random_kp, coord_kp, 1, "shard-byz-rand", 1280, init_weights, rand_final
    )

    all_6 = honest_envelopes + [env_inv, env_rand]

    # 1. Honest-only reference merge
    ref_merger = OuterNesterovMerger(init_weights, outer_lr=0.8, outer_momentum=0.0)
    ref_res = ref_merger.merge_envelopes(honest_envelopes, coord_kp.public_key())
    honest_only_loss = _eval_loss(cfg, ref_res.master_weights, loader)

    # 2. Naive unclipped merge (proves the attack actually breaks naive averaging!)
    naive_merger = OuterNesterovMerger(init_weights, outer_lr=0.8, outer_momentum=0.0)
    naive_res = naive_merger.merge_envelopes(all_6, coord_kp.public_key())
    naive_poisoned_loss = _eval_loss(cfg, naive_res.master_weights, loader)

    # 3. Multi-Krum + Trimmed Mean ByzantineOuterMerger
    krum_merger = ByzantineOuterMerger(
        init_weights, outer_lr=0.8, outer_momentum=0.0, num_byzantine=2, trim_count=1
    )
    report = krum_merger.merge_envelopes(all_6, coord_kp.public_key())
    krum_loss = _eval_loss(cfg, report.merge_result.master_weights, loader)

    print(
        f"6-peer Byzantine test (4 honest + 2 attackers): init_loss={init_loss:.4f}, "
        f"honest_only={honest_only_loss:.4f}, naive_poisoned={naive_poisoned_loss:.4f}, "
        f"multi_krum={krum_loss:.4f}"
    )

    assert set(report.rejected_peer_ids) == {byz_inverted_kp.peer_id(), byz_random_kp.peer_id()}
    assert set(report.accepted_peer_ids) == {kp.peer_id() for kp in honest_kps}
    assert naive_poisoned_loss > init_loss, "Byzantine attack should degrade naive averaging"
    assert krum_loss < init_loss, "Multi-Krum must preserve loss reduction"
    assert abs(krum_loss - honest_only_loss) < 0.15, (
        f"Multi-Krum loss {krum_loss:.4f} diverged from honest baseline {honest_only_loss:.4f}"
    )


def test_phase6_stealth_poisoner_bisected_to_exact_step_and_routing() -> None:
    """Acceptance Criterion 2: A stealthy low-magnitude poisoning peer is selected via drand,
    routed to a same-arch auditor, caught by ReplayAuditor, and bisected to the exact tampered step.
    """
    torch.manual_seed(101)
    cfg = MoEConfig(
        vocab_size=32,
        d_model=32,
        n_heads=2,
        n_layers=2,
        num_experts=4,
        top_k=2,
        expert_hidden_dim=32,
        max_seq_len=16,
    )
    loader = _batch_loader(vocab=32, seq_len=16, batch_size=2)
    init_model = FineGrainedMoEModel(cfg)
    init_weights = {k: v.detach().cpu().float().clone() for k, v in init_model.state_dict().items()}

    # Verify 2% / 20% drand selection + same-GPU-architecture routing (Tier 1 audits Tier 2).
    target_kp = KeyPair.generate()
    auditor_same_arch_kp = KeyPair.generate()
    auditor_diff_arch_kp = KeyPair.generate()

    assignments = select_replay_audits(
        round_id=5,
        drand_randomness=b"drand-round-5-randomness-32bytes",
        submitted_targets=[
            PeerAuditProfile(target_kp.peer_id(), control_pb2.TIER_2, "sm_89"),
        ],
        candidate_auditors=[
            PeerAuditProfile(target_kp.peer_id(), control_pb2.TIER_2, "sm_89"),
            PeerAuditProfile(auditor_diff_arch_kp.peer_id(), control_pb2.TIER_1, "rdna3"),
            PeerAuditProfile(auditor_same_arch_kp.peer_id(), control_pb2.TIER_1, "sm_89"),
        ],
        audit_rate=0.20,
        force_min_audits=1,
    )
    assert len(assignments) == 1
    assert assignments[0].auditor_peer_id == auditor_same_arch_kp.peer_id()
    assert assignments[0].same_arch_matched

    # Record a 50-step segment where the stealthy attacker injects a subtle +2e-3 poison
    # into a single weight tensor at EXACT step 27!
    tampered_step = 27
    shards = [(i * 64, 64) for i in range(50)]

    def stealth_poison_hook(step_idx: int, opt: StagedZeROOffloadAdamW) -> None:
        if step_idx == tampered_step:
            with torch.no_grad():
                opt.master_params["lm_head.weight"].add_(2.5e-3)
                opt._sync_master_to_model()

    poisoned_trace = record_worker_segment(
        cfg=cfg,
        initial_weights=init_weights,
        shard_offsets=shards,
        batch_loader=loader,
        lr=2e-3,
        step_hook=stealth_poison_hook,
    )

    auditor = ReplayAuditor(
        auditor_kp=auditor_same_arch_kp,
        cfg=cfg,
        batch_loader=loader,
        lr=2e-3,
        auditor_gpu_arch="sm_89",
    )
    verdict = auditor.audit_segment(
        challenge_id=assignments[0].challenge_id,
        round_id=5,
        target_peer_id=target_kp.peer_id(),
        initial_weights=init_weights,
        claimed_trace=poisoned_trace,
    )

    print(
        f"Replay audit bisection: outcome={verdict.outcome}, "
        f"divergent_step={verdict.divergent_step_index} (expected {tampered_step}), "
        f"max_abs_delta={verdict.max_abs_delta:.6f}, max_ulp={verdict.max_ulp_delta:.0f}"
    )

    assert verdict.outcome == dataplane_pb2.AUDIT_OUTCOME_CHEAT_DETECTED
    assert verdict.divergent_step_index == tampered_step
    assert verdict.expected_step_hash != verdict.observed_step_hash
    assert verify_audit_verdict_signature(verdict)


def test_phase6_cross_gpu_ulp_rounding_noise_zero_false_positives() -> None:
    """Acceptance Criterion 3: Injecting small simulated cross-GPU IEEE-754 ULP rounding noise
    into an honest worker across 50 inner steps produces ZERO false positives.
    """
    torch.manual_seed(202)
    cfg = MoEConfig(
        vocab_size=32,
        d_model=32,
        n_heads=2,
        n_layers=2,
        num_experts=4,
        top_k=2,
        expert_hidden_dim=32,
        max_seq_len=16,
    )
    loader = _batch_loader(vocab=32, seq_len=16, batch_size=2)
    init_model = FineGrainedMoEModel(cfg)
    init_weights = {k: v.detach().cpu().float().clone() for k, v in init_model.state_dict().items()}
    shards = [(i * 64, 64) for i in range(50)]

    auditor_kp = KeyPair.generate()
    auditor = ReplayAuditor(
        auditor_kp=auditor_kp,
        cfg=cfg,
        batch_loader=loader,
        lr=2e-3,
        max_ulp_tolerance=64,
        abs_noise_floor=2e-5,
        max_rel_l2_tolerance=1e-3,
        auditor_gpu_arch="sm_89",
    )

    # Simulate 3 different cross-GPU rounding noise profiles (1–4 ULP mantissa jitter per step!).
    for seed in (1, 2, 3):
        rng = np.random.default_rng(seed)

        def ulp_drift_hook(_step_idx: int, opt: StagedZeROOffloadAdamW) -> None:
            with torch.no_grad():
                for name, param in opt.master_params.items():
                    arr = param.cpu().numpy().copy()
                    # Perturb lower mantissa bits by ±1 ULP on 20% of non-zero floats (simulating cuBLAS/BF16 drift)
                    int_view = arr.view(np.int32)
                    mask = (np.abs(arr) > 1e-4) & (rng.random(arr.shape) < 0.20)
                    jitter = rng.choice(np.array([-1, 1], dtype=np.int32), size=arr.shape)
                    int_view[mask] += jitter[mask]
                    param.copy_(torch.from_numpy(arr))
                opt._sync_master_to_model()

        noisy_honest_trace = record_worker_segment(
            cfg=cfg,
            initial_weights=init_weights,
            shard_offsets=shards,
            batch_loader=loader,
            lr=2e-3,
            step_hook=ulp_drift_hook,
        )
        verdict = auditor.audit_segment(
            challenge_id=f"ulp-test-{seed}",
            round_id=6,
            target_peer_id=KeyPair.generate().peer_id(),
            initial_weights=init_weights,
            claimed_trace=noisy_honest_trace,
        )
        # Hashes differ due to ULP noise, yet IEEE-754 error bounds MUST pass with ZERO false positives!
        assert verdict.expected_step_hash != verdict.observed_step_hash
        assert verdict.outcome == dataplane_pb2.AUDIT_OUTCOME_PASS, (
            f"False positive on honest ULP noise (seed={seed}): "
            f"max_ulp={verdict.max_ulp_delta}, max_abs={verdict.max_abs_delta}"
        )
        assert verify_audit_verdict_signature(verdict)
    print("Cross-GPU IEEE-754 ULP rounding noise tests (3/3 seeds): 0 false positives.")


def test_phase6_tier3_toploc_spot_checking() -> None:
    """Verify Tier 3 TOPLOC 20%-CI spot-check selection, honest proof pass, and lazy forgery detection."""
    torch.manual_seed(303)
    cfg = MoEConfig(
        vocab_size=32,
        d_model=32,
        n_heads=2,
        n_layers=2,
        num_experts=4,
        top_k=2,
        expert_hidden_dim=32,
        max_seq_len=32,
    )
    model = FineGrainedMoEModel(cfg)
    worker_kp = KeyPair.from_seed(b"phase6-toploc-deterministic-32by")
    t3 = Tier3StatelessWorker(worker_kp, model)
    res = t3.run_until(round_id=8, deadline_monotonic=time.monotonic() + 5.0, max_tasks=20)
    assert len(res.proofs) == 20

    selected = select_toploc_spot_checks(res.proofs, b"drand-toploc-32-byte-randomness!", audit_rate=0.20)
    assert len(selected) >= 1

    # Honest proof passes cleanly.
    honest_check = verify_toploc_proof(res.proofs[0], model, epsilon=1e-2)
    assert honest_check.passed and honest_check.max_coeff_delta < 1e-5

    # Forged / lazy Tier 3 proof (mutated polynomial coefficients + re-signed) is caught!
    forged = dataplane_pb2.TOPLOCProof()
    forged.CopyFrom(res.proofs[0])
    bad_coeffs = np.frombuffer(forged.poly_coefficients[0], dtype="<f4").copy() + 5.0
    forged.poly_coefficients[0] = bad_coeffs.tobytes()
    from crypto import DOMAIN_TOPLOC_PROOF
    from pipeline import canonical_toploc_payload

    forged.worker_sig = worker_kp.sign_domain(DOMAIN_TOPLOC_PROOF, canonical_toploc_payload(forged))
    forged_check = verify_toploc_proof(forged, model, epsilon=1e-2)
    assert not forged_check.passed
