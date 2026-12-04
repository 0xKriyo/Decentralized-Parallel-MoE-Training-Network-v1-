"""Unit tests for Step 2 ML stability hardening:
1. MoEConfig.rtx3060_50m() parameter budget & architecture invariants.
2. Auxiliary load-balancing loss + normalized router utilization entropy tracking.
3. Router/gating & RMSNorm/LayerNorm exemption from 2-bit Top-k sparsification (dense BF16 sync).
4. Per-(expert_group_id, param_name) SparseLoCo error-feedback isolation across VRF reassignments.
5. Outer pseudo-gradient norm clipping + stable Nesterov momentum under 5x-10x DyLU step skew.
"""

from __future__ import annotations

import math

import torch

from crypto import KeyPair
from model.moe import FineGrainedMoEModel, MoEConfig
from training.dylu import DyLURoundConfig, DyLUWorker, LocalFencedLeaseBroker
from training.sparseloco import (
    DENSE_BF16_SCALE_SENTINEL,
    OuterNesterovMerger,
    SparseLoCoCompressor,
    clip_outer_pseudo_gradient,
    decompress_chunks,
    is_sparseloco_exempt,
)
from training.zero_offload import StagedZeROOffloadAdamW
from verification.krum import ByzantineOuterMerger


def _make_batch_loader(vocab_size: int = 64, seq_len: int = 16):
    def _load(offset: int, token_count: int) -> tuple[torch.Tensor, torch.Tensor]:
        batch = max(1, token_count // seq_len)
        g = torch.Generator().manual_seed(1337 + int(offset))
        base = torch.randint(0, vocab_size, (batch, seq_len), generator=g)
        targets = (base + 1) % vocab_size
        return base, targets

    return _load


def test_rtx3060_50m_config_budget_and_router_entropy() -> None:
    torch.manual_seed(42)
    cfg = MoEConfig.rtx3060_50m()
    assert cfg.num_experts == 8
    assert cfg.top_k == 2
    assert cfg.max_seq_len == 512

    model = FineGrainedMoEModel(cfg)
    total_params = model.num_parameters()
    assert 45_000_000 <= total_params <= 55_000_000, f"unexpected param count: {total_params}"

    # Verify forward pass produces finite loss, positive aux loss, and healthy router entropy.
    x = torch.randint(0, cfg.vocab_size, (1, 32))
    y = (x + 1) % cfg.vocab_size
    logits, loss, aux_loss = model(x, targets=y)
    assert logits.shape == (1, 32, cfg.vocab_size)
    assert loss is not None and torch.isfinite(loss)
    assert torch.isfinite(aux_loss) and float(aux_loss.item()) > 0.0

    rstats = model.router_utilization_stats()
    assert 0.5 <= rstats["mean_entropy"] <= 1.0001
    assert rstats["min_entropy"] > 0.3

    # Force router collapse on layer 0 (constant positive input routes 100% of tokens to experts 0 & 1
    # -> exact normalized Shannon entropy log(2)/log(8) = 1/3, aux_loss spikes above uniform 1.0).
    with torch.no_grad():
        gate = model.layers[0].router.gate
        gate.weight.zero_()
        gate.weight[0, 0] = 10.0
        gate.weight[1, 0] = 9.0
    _, _, collapsed_aux = model.layers[0].router(torch.ones((32, cfg.d_model)))
    assert abs(model.layers[0].router.last_utilization_entropy - (1.0 / 3.0)) < 1e-4
    assert float(collapsed_aux.item()) > 3.5


def test_sparseloco_router_and_norm_bf16_exemption_and_ef_conservation() -> None:
    torch.manual_seed(11)
    model = FineGrainedMoEModel(MoEConfig.tiny_ci())
    theta_0 = {k: v.detach().clone() for k, v in model.named_parameters()}
    theta_h = {k: v + 0.02 * torch.randn_like(v) for k, v in theta_0.items()}
    shapes = {k: v.shape for k, v in theta_0.items()}

    comp = SparseLoCoCompressor(topk_ratio=0.05)
    chunks = comp.compress_pseudo_gradients(theta_0, theta_h, expert_group_id=0)

    exempt_count = 0
    sparse_count = 0
    for ch in chunks:
        if is_sparseloco_exempt(ch.tensor_name):
            exempt_count += 1
            assert ch.scale_factor == DENSE_BF16_SCALE_SENTINEL
            assert ch.indices_bytes == b""
            assert ch.total_elements == len(ch.quantized_2bit_values) // 2
        else:
            sparse_count += 1
            assert ch.scale_factor >= 0.0
            assert len(ch.indices_bytes) > 0

    assert exempt_count >= 5, "expected router gates and RMSNorm weights to be exempt"
    assert sparse_count > 0

    reconstructed = decompress_chunks(chunks, shapes)
    for name, t0 in theta_0.items():
        true_delta = t0 - theta_h[name]
        rec = reconstructed[name]
        ef = comp.error_feedback_by_group[(0, name)]
        # Exact residual conservation: rec + ef == true_delta for BOTH dense BF16 and 2-bit Top-k!
        assert torch.allclose(rec + ef, true_delta, atol=1e-5, rtol=1e-4), f"EF drift on {name}"
        if is_sparseloco_exempt(name):
            rel_err = float((rec - true_delta).norm() / (true_delta.norm() + 1e-12))
            assert rel_err < 0.02, f"unexpectedly large BF16 error on exempt param {name}: {rel_err}"


def test_sparseloco_error_feedback_isolated_by_expert_group() -> None:
    torch.manual_seed(99)
    comp = SparseLoCoCompressor(topk_ratio=0.1)
    t0 = {"layers.0.experts.0.w1.weight": torch.zeros(16, 16)}
    t1 = {"layers.0.experts.0.w1.weight": torch.randn(16, 16) * 0.1}
    t2 = {"layers.0.experts.0.w1.weight": torch.randn(16, 16) * -0.5}

    comp.compress_pseudo_gradients(t0, t1, expert_group_id=1)
    ef_g1_before = comp.error_feedback_by_group[(1, "layers.0.experts.0.w1.weight")].clone()
    assert float(ef_g1_before.abs().sum()) > 0.0

    # VRF reassignment to expert_group_id=2 must NOT touch group 1's residual buffer!
    comp.compress_pseudo_gradients(t0, t2, expert_group_id=2)
    assert torch.equal(
        comp.error_feedback_by_group[(1, "layers.0.experts.0.w1.weight")],
        ef_g1_before,
    )
    assert not torch.equal(
        comp.error_feedback_by_group[(2, "layers.0.experts.0.w1.weight")],
        ef_g1_before,
    )


def test_outer_pseudo_gradient_clipping_and_dylu_10x_step_skew_stability() -> None:
    # 1. Direct norm clipping check.
    big_delta = {
        "a": torch.full((64,), 10.0),
        "b": torch.full((64,), -10.0),
    }
    raw_norm, clipped_norm = clip_outer_pseudo_gradient(big_delta, max_norm=2.5)
    assert raw_norm > 100.0
    assert math.isclose(clipped_norm, 2.5, rel_tol=1e-4)
    actual_norm = math.sqrt(sum(float(v.pow(2).sum().item()) for v in big_delta.values()))
    assert math.isclose(actual_norm, 2.5, rel_tol=1e-4)

    # 2. Multi-round heterogeneous DyLU convergence under ~5x-10x inner-step skew.
    torch.manual_seed(7)
    coord_kp = KeyPair.generate()
    broker = LocalFencedLeaseBroker(coord_kp, lease_ttl_sec=10.0, tokens_per_shard=64)
    loader = _make_batch_loader(vocab_size=64, seq_len=16)

    cfg = MoEConfig.tiny_ci()
    base_model = FineGrainedMoEModel(cfg)
    init_weights = {k: v.detach().cpu().clone() for k, v in base_model.named_parameters()}
    merger = OuterNesterovMerger(
        init_weights,
        outer_lr=0.7,
        outer_momentum=0.9,
        max_outer_delta_norm=5.0,
    )
    byz_merger = ByzantineOuterMerger(
        init_weights,
        outer_lr=0.7,
        outer_momentum=0.9,
        max_outer_delta_norm=5.0,
    )
    assert byz_merger.max_outer_delta_norm == 5.0

    # Create 1 fast worker (~6-10x faster) and 2 slow workers.
    workers: list[tuple[DyLUWorker, float]] = []
    for delay in (0.0, 0.16, 0.16):
        m = FineGrainedMoEModel(cfg)
        opt = StagedZeROOffloadAdamW(m, lr=2e-3, offload_to_cpu=True)
        opt.load_master_weights(init_weights)
        w = DyLUWorker(
            keypair=KeyPair.generate(),
            model=m,
            optimizer=opt,
            compressor=SparseLoCoCompressor(topk_ratio=0.1),
            lease_client=broker,
            coordinator_pub_key=coord_kp.public_key(),
            batch_loader=loader,
            device="cpu",
        )
        workers.append((w, delay))

    def _eval_loss(weights: dict[str, torch.Tensor]) -> float:
        m = FineGrainedMoEModel(cfg)
        with torch.no_grad():
            for n, p in m.named_parameters():
                p.copy_(weights[n])
        m.eval()
        x, y = loader(5000, 64)
        _, loss, _ = m(x, targets=y)
        assert loss is not None
        return float(loss.item())

    losses = [_eval_loss(merger.master_weights)]
    max_skew = 0.0
    for r in range(1, 5):
        broker.enqueue_round(round_id=r, num_shards=256, base_offset=r * 1000)
        envs = []
        steps_this_round = []
        for w, delay in workers:
            w.optimizer.load_master_weights(merger.master_weights)
            st = w.run_round(
                DyLURoundConfig(
                    round_id=r,
                    expert_group_id=0,
                    round_duration_sec=0.36,
                    grace_sec=0.5,
                    simulated_step_delay_sec=delay,
                )
            )
            assert st.mean_router_entropy > 0.3
            steps_this_round.append(st.inner_steps)
            envs.append(st.envelope)
        if min(steps_this_round) > 0:
            max_skew = max(max_skew, max(steps_this_round) / min(steps_this_round))
        res = merger.merge_envelopes(
            envs,
            coordinator_pub_key=coord_kp.public_key(),
            expected_round_id=r,
            expected_expert_group_id=0,
        )
        assert res.clipped_outer_norm <= 5.0001
        cur_loss = _eval_loss(res.master_weights)
        assert math.isfinite(cur_loss)
        losses.append(cur_loss)

    assert max_skew >= 5.0, f"expected >=5x heterogeneous DyLU step skew, got {max_skew:.2f}x"
    assert losses[-1] < losses[0], f"expected loss to decrease under DyLU skew: {losses}"
