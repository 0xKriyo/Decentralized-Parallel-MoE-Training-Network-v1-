"""Phase 5 acceptance tests:
1. 4-stage Tier 2 1F1B pipeline training over throttled 50 Mbps / 25 ms RTT links
   with BOTH Mode A (Subspace Projection) and Mode B (Shared-PRF Masking) achieving
   >= 90% payload size reduction versus raw FP16 activations.
2. Killing Stage 2 (0-indexed stage_index=1) mid-round causes Stages 1 and 3
   (0-indexed 0 and 2) to submit signed FaultReports within 5 seconds, drops ONLY
   Stage 2's reliability score by 0.25, and immediately transitions all 3 surviving
   stages (Stages 1, 3, and 4) into Tier 3 stateless spillover tasks emitting verified
   TOPLOC proofs until the round boundary.
"""

from __future__ import annotations

import time

import torch

from crypto import KeyPair
from model import MoEConfig
from pipeline import (
    LocalFaultCoordinator,
    SharedPRFMaskCompressor,
    SubspaceProjectionCompressor,
    ThrottledPipelineBus,
    run_4stage_1f1b_pipeline,
    two_circuit_anchor_sync,
    verify_toploc_signature,
)


def _make_microbatches(
    num_mb: int = 8, batch_size: int = 4, seq_len: int = 16, vocab: int = 64
) -> list[tuple[torch.Tensor, torch.Tensor]]:
    g = torch.Generator().manual_seed(2026)
    batches = []
    for _ in range(num_mb):
        starts = torch.randint(0, vocab, (batch_size, 1), generator=g)
        strides = torch.randint(1, 4, (batch_size, 1), generator=g)
        steps = torch.arange(seq_len + 1).unsqueeze(0)
        seq = (starts + steps * strides) % vocab
        batches.append((seq[:, :-1].long(), seq[:, 1:].long()))
    return batches


def _tiny_4layer_cfg() -> MoEConfig:
    return MoEConfig(
        vocab_size=64,
        d_model=128,
        n_heads=4,
        n_layers=4,
        num_experts=4,
        top_k=2,
        expert_hidden_dim=128,
        max_seq_len=32,
    )


def test_phase5_4stage_pipeline_subspace_mode_a_over_90pct_reduction() -> None:
    """Acceptance Criterion 1 (Mode A — Subspace Projection) on 50 Mbps / 25 ms RTT links."""
    torch.manual_seed(7)
    cfg = _tiny_4layer_cfg()
    stage_kps = [KeyPair.generate() for _ in range(4)]
    coord = LocalFaultCoordinator([(kp.peer_id(), kp.public_key()) for kp in stage_kps])
    bus = ThrottledPipelineBus(num_stages=4, upload_mbps=50.0, rtt_ms=25.0)
    round_seed = b"phase5-subspace-seed-32-bytes!!!"
    microbatches = _make_microbatches(num_mb=6, batch_size=4, seq_len=16, vocab=cfg.vocab_size)

    results = run_4stage_1f1b_pipeline(
        cfg=cfg,
        round_id=1,
        pipeline_id=1,
        round_seed=round_seed,
        stage_keypairs=stage_kps,
        microbatches=microbatches,
        bus=bus,
        compressor_factory=lambda: SubspaceProjectionCompressor(
            round_seed=round_seed, pipeline_id=1, rank=8
        ),
        fault_coordinator=coord,
        keepalive_timeout_sec=2.0,
    )

    for res in results:
        assert not res.aborted, f"stage {res.stage_index} unexpectedly aborted"
        assert res.step_committed, f"stage {res.stage_index} did not commit ZeRO-Offload step"
        assert res.microbatches_completed == 6

    assert bus.total_raw_fp16_bytes > 0
    reduction = 1.0 - (bus.total_compressed_bytes / bus.total_raw_fp16_bytes)
    print(
        f"Mode A (Subspace Projection) over 50 Mbps / 25 ms RTT: "
        f"raw_fp16={bus.total_raw_fp16_bytes} B, compressed={bus.total_compressed_bytes} B, "
        f"reduction={reduction * 100:.2f}%, loss={results[3].mean_loss:.4f}"
    )
    assert reduction >= 0.90, f"expected >= 90% payload reduction, got {reduction * 100:.2f}%"
    assert len(coord.received_reports) == 0


def test_phase5_4stage_pipeline_shared_prf_mode_b_over_90pct_reduction() -> None:
    """Acceptance Criterion 1 (Mode B — Two-Circuit Shared-PRF Masking, zero index overhead)."""
    torch.manual_seed(11)
    cfg = _tiny_4layer_cfg()
    stage_kps = [KeyPair.generate() for _ in range(4)]
    coord = LocalFaultCoordinator([(kp.peer_id(), kp.public_key()) for kp in stage_kps])
    bus = ThrottledPipelineBus(num_stages=4, upload_mbps=50.0, rtt_ms=25.0)
    round_seed = b"phase5-sharedprf-seed-32-bytes!!"
    microbatches = _make_microbatches(num_mb=6, batch_size=4, seq_len=16, vocab=cfg.vocab_size)

    results = run_4stage_1f1b_pipeline(
        cfg=cfg,
        round_id=2,
        pipeline_id=2,
        round_seed=round_seed,
        stage_keypairs=stage_kps,
        microbatches=microbatches,
        bus=bus,
        compressor_factory=lambda: SharedPRFMaskCompressor(
            round_seed=round_seed, pipeline_id=2, keep_ratio=0.10
        ),
        fault_coordinator=coord,
        keepalive_timeout_sec=2.0,
    )

    for res in results:
        assert not res.aborted
        assert res.step_committed
        assert res.microbatches_completed == 6

    reduction = 1.0 - (bus.total_compressed_bytes / bus.total_raw_fp16_bytes)
    print(
        f"Mode B (Shared-PRF Masking, zero index overhead) over 50 Mbps / 25 ms RTT: "
        f"raw_fp16={bus.total_raw_fp16_bytes} B, compressed={bus.total_compressed_bytes} B, "
        f"reduction={reduction * 100:.2f}%, loss={results[3].mean_loss:.4f}"
    )
    assert reduction >= 0.90, f"expected >= 90% payload reduction, got {reduction * 100:.2f}%"

    # Verify Two-Circuit unmasked Tier 1 anchor sync helper blends cleanly.
    synced = two_circuit_anchor_sync(
        {"w": torch.ones(4, 4)}, {"w": torch.full((4, 4), 3.0)}, anchor_weight=0.5
    )
    assert torch.allclose(synced["w"], torch.full((4, 4), 2.0))


def test_phase5_kill_stage2_mid_round_fault_reports_penalty_and_tier3_spillover() -> None:
    """Acceptance Criterion 2:
    Killing Stage 2 (0-indexed stage_index=1) mid-round causes Stages 1 & 3 (0-indexed 0 & 2)
    to submit signed FaultReports within 5 seconds, drops ONLY Stage 2's reliability score
    by 0.25, and transitions all 3 surviving stages (Stages 1, 3, and 4) into Tier 3 spillover
    tasks emitting valid TOPLOC proofs until the round boundary.
    """
    torch.manual_seed(21)
    cfg = _tiny_4layer_cfg()
    stage_kps = [KeyPair.generate() for _ in range(4)]
    initial_score = 0.30
    coord = LocalFaultCoordinator(
        [(kp.peer_id(), kp.public_key()) for kp in stage_kps],
        initial_score=initial_score,
        abort_penalty=0.25,
    )
    bus = ThrottledPipelineBus(num_stages=4, upload_mbps=50.0, rtt_ms=25.0)
    round_seed = b"phase5-failfast-seed-32-bytes!!!"
    microbatches = _make_microbatches(num_mb=8, batch_size=2, seq_len=16, vocab=cfg.vocab_size)

    # Round window ends 1.5s from now so survivors have ~0.8s+ to execute Tier 3 spillover tasks!
    round_end = time.monotonic() + 1.5

    results = run_4stage_1f1b_pipeline(
        cfg=cfg,
        round_id=3,
        pipeline_id=7,
        round_seed=round_seed,
        stage_keypairs=stage_kps,
        microbatches=microbatches,
        bus=bus,
        compressor_factory=lambda: SubspaceProjectionCompressor(
            round_seed=round_seed, pipeline_id=7, rank=8
        ),
        fault_coordinator=coord,
        keepalive_timeout_sec=0.35,
        round_end_monotonic=round_end,
        kill_stage_on_mb=(1, 1),  # Kill 1-indexed Stage 2 (0-indexed stage 1) on micro-batch 1!
    )

    # 1. All stages aborted the broken pipeline (none committed partial poisoned pipeline gradients).
    for res in results:
        assert res.aborted
        assert not res.step_committed

    # 2. Adjacent neighbors (0-indexed stages 0 and 2, i.e. 1-indexed Stages 1 and 3)
    #    submitted valid Ed25519-signed FaultReports naming stage_index=1 within < 5 seconds!
    assert results[0].fault_report_sent is not None
    assert results[2].fault_report_sent is not None
    assert results[1].fault_report_sent is None  # Dead stage
    assert results[3].fault_report_sent is None  # Non-adjacent stage 4 did not falsely accuse

    for adj_idx in (0, 2):
        fr = results[adj_idx].fault_report_sent
        assert fr is not None
        assert fr.accused_stage_index == 1
        assert fr.accused_peer_id == stage_kps[1].peer_id()
        assert results[adj_idx].fault_report_latency_sec < 5.0, (
            f"Stage {adj_idx+1} fault report took {results[adj_idx].fault_report_latency_sec:.2f}s (>= 5s)"
        )

    # 3. ONLY Stage 2's reliability score dropped by exactly 0.25 (0.30 -> 0.05); survivors untouched!
    assert coord.scores[stage_kps[1].peer_id()] == round(initial_score - 0.25, 4)
    for survivor_idx in (0, 2, 3):
        assert coord.scores[stage_kps[survivor_idx].peer_id()] == initial_score, (
            f"Innocent surviving stage {survivor_idx+1} score was mutated!"
        )

    # 4. All 3 surviving PCs (Stages 1, 3, and 4 -> 0-indexed 0, 2, 3) transitioned immediately
    #    into Tier 3 spillover tasks and emitted verifiable Ed25519-signed TOPLOC proofs!
    assert results[1].spillover is None  # Dead stage
    for survivor_idx in (0, 2, 3):
        sp = results[survivor_idx].spillover
        assert sp is not None, f"Surviving stage {survivor_idx+1} failed to enter Tier 3 spillover"
        assert sp.tasks_completed >= 1, f"Surviving stage {survivor_idx+1} completed 0 Tier 3 tasks"
        assert sp.tokens_generated > 0
        for proof in sp.proofs:
            assert verify_toploc_signature(proof), "TOPLOC proof signature invalid"
            assert len(proof.topk_indices) > 0 and len(proof.poly_coefficients) > 0

    print(
        f"Kill Stage 2 verified: FaultReports from Stage 1 ({results[0].fault_report_latency_sec:.2f}s) "
        f"& Stage 3 ({results[2].fault_report_latency_sec:.2f}s), "
        f"Stage 2 score={coord.scores[stage_kps[1].peer_id()]:.2f} (others={initial_score:.2f}), "
        f"Tier 3 spillover tasks={[results[i].spillover.tasks_completed for i in (0, 2, 3)]}"
    )
