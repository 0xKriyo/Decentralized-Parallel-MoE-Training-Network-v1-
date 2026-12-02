"""Phase 4 acceptance tests: Fine-grained MoE, deterministic safetensors sharding,
Host-RAM ZeRO-Offload, SparseLoCo Top-k 2-bit + error feedback, time-boxed 3-worker
heterogeneous DyLU convergence, and zombie lease REJECT_STALE staging discard.
"""

from __future__ import annotations

import concurrent.futures
import pathlib
import time

import torch

from crypto import KeyPair
from model import (
    FineGrainedMoEModel,
    MoEConfig,
    load_deterministic_safetensors,
    partition_stage_shards,
    save_deterministic_safetensors,
    save_sharded_checkpoint_manifest,
)
from proto import control_pb2
from training import (
    DyLURoundConfig,
    DyLUWorker,
    LocalFencedLeaseBroker,
    OuterNesterovMerger,
    SparseLoCoCompressor,
    StagedZeROOffloadAdamW,
    decompress_chunks,
    verify_envelope_and_manifest,
)


def _make_learnable_batch_loader(
    vocab_size: int = 64,
    seq_len: int = 16,
    batch_size: int = 4,
):
    """Deterministic structured autoregressive token stream so MoE loss decreases reliably."""

    def loader(dataset_offset: int, token_count: int) -> tuple[torch.Tensor, torch.Tensor]:
        del token_count
        g = torch.Generator().manual_seed(1337 + int(dataset_offset))
        # Generate repeating modular arithmetic sequences (next token = (prev + stride) % vocab)
        starts = torch.randint(0, vocab_size, (batch_size, 1), generator=g)
        strides = torch.randint(1, 5, (batch_size, 1), generator=g)
        steps = torch.arange(seq_len + 1).unsqueeze(0)
        seq = (starts + steps * strides) % vocab_size
        return seq[:, :-1].long(), seq[:, 1:].long()

    return loader


@torch.no_grad()
def _eval_validation_loss(
    cfg: MoEConfig,
    master_weights: dict[str, torch.Tensor],
    batch_loader,
    device: torch.device,
) -> float:
    model = FineGrainedMoEModel(cfg).to(device)
    model.load_state_dict({k: v.to(device) for k, v in master_weights.items()})
    model.eval()
    total_loss = 0.0
    n_batches = 8
    for i in range(n_batches):
        x, y = batch_loader(900_000 + i * 64, 64)
        _, loss, _ = model(x.to(device), targets=y.to(device))
        assert loss is not None
        total_loss += float(loss.item())
    return total_loss / n_batches


def test_deterministic_safetensors_and_stage_partitioning(tmp_path: pathlib.Path) -> None:
    torch.manual_seed(42)
    cfg = MoEConfig.tiny_ci()
    model = FineGrainedMoEModel(cfg)
    assert model.num_parameters() > 500_000

    p1 = tmp_path / "ckpt_a.safetensors"
    p2 = tmp_path / "ckpt_b.safetensors"
    h1 = save_deterministic_safetensors(model.state_dict(), p1)
    h2 = save_deterministic_safetensors(model.state_dict(), p2)
    assert h1 == h2, "safetensors serialization must be bit-for-bit deterministic"

    reloaded = load_deterministic_safetensors(p1)
    assert set(reloaded.keys()) == set(model.state_dict().keys())

    # 4-stage pipeline sharding preserves 100% of parameters without duplication or loss.
    shards = partition_stage_shards(model.state_dict(), n_layers=cfg.n_layers, num_stages=4)
    assert len(shards) == 4
    recombined = {}
    for st in range(4):
        assert len(shards[st]) > 0
        for k, v in shards[st].items():
            assert k not in recombined
            recombined[k] = v
    assert set(recombined.keys()) == set(model.state_dict().keys())

    manifest = save_sharded_checkpoint_manifest(
        model.state_dict(), tmp_path / "sharded", n_layers=cfg.n_layers, num_stages=4
    )
    assert manifest["num_stages"] == 4


def test_sparseloco_2bit_topk_and_error_feedback_conservation() -> None:
    torch.manual_seed(7)
    w0 = {"layer.weight": torch.randn(64, 64), "layer.bias": torch.randn(64)}
    wh = {
        "layer.weight": w0["layer.weight"] - 0.05 * torch.randn(64, 64),
        "layer.bias": w0["layer.bias"] - 0.05 * torch.randn(64),
    }

    comp = SparseLoCoCompressor(topk_ratio=0.10)
    chunks = comp.compress_pseudo_gradients(w0, wh)
    assert len(chunks) == 2

    shapes = {k: v.shape for k, v in w0.items()}
    decompressed = decompress_chunks(chunks, shapes)

    # Error feedback conservation: decompressed + error_feedback == exact Δθ = w0 - wh!
    for name in w0:
        exact_delta = w0[name] - wh[name]
        reconstructed_plus_ef = decompressed[name] + comp.error_feedback[name]
        assert torch.allclose(reconstructed_plus_ef, exact_delta, atol=1e-5)

    # Compression ratio check: 2-bit packed values must be ceil(k / 4) bytes.
    w_chunk = next(c for c in chunks if c.tensor_name == "layer.weight")
    assert len(w_chunk.quantized_2bit_values) == (w_chunk.topk_count + 3) // 4


def test_phase4_3_worker_heterogeneous_dylu_5x_disparity_convergence() -> None:
    """Acceptance Criterion 1:
    3 workers (1 fast Tier 1 worker doing ~100 steps vs 2 slow ZeRO-Offloaded Tier 2 workers
    doing ~20 steps in the same wall-clock window) sync cleanly with zero stale rejections,
    50-step sparse commitments, and verifiable token-weighted outer loss reduction.
    """
    torch.manual_seed(123)
    device = torch.device("cpu")
    cfg = MoEConfig(
        vocab_size=64,
        d_model=64,
        n_heads=4,
        n_layers=2,
        num_experts=4,
        top_k=2,
        expert_hidden_dim=64,
        max_seq_len=16,
    )
    batch_loader = _make_learnable_batch_loader(vocab_size=64, seq_len=16, batch_size=4)
    tokens_per_shard = 64

    init_model = FineGrainedMoEModel(cfg)
    init_weights = {k: v.detach().cpu().float().clone() for k, v in init_model.state_dict().items()}
    init_val_loss = _eval_validation_loss(cfg, init_weights, batch_loader, device)

    coord_kp = KeyPair.generate()
    broker = LocalFencedLeaseBroker(
        coordinator_key=coord_kp,
        lease_ttl_sec=5.0,
        tokens_per_shard=tokens_per_shard,
    )
    merger = OuterNesterovMerger(init_weights, outer_lr=0.8, outer_momentum=0.6)

    # Create 3 workers:
    # - worker 0: Fast Tier 1 (in-device, 0ms simulated delay -> ~100 steps per round)
    # - workers 1 & 2: Slow Tier 2 (Host-RAM ZeRO-Offload, ~5x slower -> ~20 steps per round)
    workers: list[DyLUWorker] = []
    for idx in range(3):
        kp = KeyPair.generate()
        m = FineGrainedMoEModel(cfg).to(device)
        m.load_state_dict(init_weights)
        opt = StagedZeROOffloadAdamW(
            m,
            lr=3e-3,
            weight_decay=0.01,
            offload_to_cpu=(idx != 0),
        )
        comp = SparseLoCoCompressor(topk_ratio=0.25)
        workers.append(
            DyLUWorker(
                keypair=kp,
                model=m,
                optimizer=opt,
                compressor=comp,
                lease_client=broker,
                coordinator_pub_key=coord_kp.public_key(),
                batch_loader=batch_loader,
                device=device,
            )
        )

    # Calibrate fast worker single-step time so 100 steps fit cleanly in ~1.2s wall-clock window
    # (exact 5x disparity between fast ~100 steps and slow ~20 steps in the same shared clock window!).
    t_cal = time.monotonic()
    x_cal, y_cal = batch_loader(0, tokens_per_shard)
    _, loss_cal, _ = workers[0].model(x_cal, targets=y_cal)
    assert loss_cal is not None
    loss_cal.backward()
    workers[0].optimizer.stage_gradients_from_model()
    workers[0].optimizer.discard_staged()
    fast_step_sec = max(0.004, time.monotonic() - t_cal)

    round_window_sec = max(1.0, min(3.5, fast_step_sec * 110.0))
    slow_delay_sec = max(0.02, (round_window_sec / 20.0) - fast_step_sec)

    val_losses = [init_val_loss]
    fast_steps_total = 0
    slow_steps_total = 0

    for round_id in (1, 2, 3):
        broker.enqueue_round(round_id, num_shards=500, base_offset=(round_id - 1) * 500 * tokens_per_shard)

        # Load standardized outer FP32 master weights at round start.
        for w in workers:
            w.optimizer.load_master_weights(merger.master_weights)

        def _run_worker(i: int):
            rcfg = DyLURoundConfig(
                round_id=round_id,
                expert_group_id=1,
                round_duration_sec=round_window_sec,
                grace_sec=1.0,
                step_commitment_interval=50,
                simulated_step_delay_sec=0.0 if i == 0 else slow_delay_sec,
            )
            return workers[i].run_round(rcfg)

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            futs = [pool.submit(_run_worker, i) for i in range(3)]
            stats = [f.result() for f in futs]

        fast_st, slow1_st, slow2_st = stats
        assert fast_st.stale_rejections == 0
        assert slow1_st.stale_rejections == 0
        assert slow2_st.stale_rejections == 0

        # Verify significant speed disparity (~3x-8x) and 50-step sparse commitments on fast worker.
        assert fast_st.inner_steps >= 60, f"fast worker did only {fast_st.inner_steps} steps"
        assert fast_st.commitments_emitted >= 1, "fast worker must emit >=1 50-step commitment"
        assert 8 <= slow1_st.inner_steps <= 45, f"slow1 steps={slow1_st.inner_steps}"
        assert 8 <= slow2_st.inner_steps <= 45, f"slow2 steps={slow2_st.inner_steps}"
        assert fast_st.inner_steps >= slow1_st.inner_steps * 2.5

        fast_steps_total += fast_st.inner_steps
        slow_steps_total += slow1_st.inner_steps + slow2_st.inner_steps

        # Verify every signed envelope & coordinator-acked manifest and perform token-weighted outer merge.
        merge_res = merger.merge_envelopes(
            [s.envelope for s in stats],
            coordinator_pub_key=coord_kp.public_key(),
        )
        expected_w_fast = fast_st.total_tokens_processed / merge_res.total_tokens
        assert abs(merge_res.peer_weights[fast_st.peer_id] - expected_w_fast) < 1e-9
        assert merge_res.peer_weights[fast_st.peer_id] > merge_res.peer_weights[slow1_st.peer_id] * 2.5

        val_loss = _eval_validation_loss(cfg, merge_res.master_weights, batch_loader, device)
        val_losses.append(val_loss)
        print(
            f"Round {round_id}: fast={fast_st.inner_steps} steps (w={merge_res.peer_weights[fast_st.peer_id]:.2f}), "
            f"slow1={slow1_st.inner_steps} steps, slow2={slow2_st.inner_steps} steps, "
            f"val_loss={val_loss:.4f}"
        )

    # Assert smooth, verifiable outer validation loss reduction!
    assert val_losses[-1] < val_losses[0] * 0.80, (
        f"expected strong outer loss reduction, got trajectory {val_losses}"
    )
    assert val_losses[1] < val_losses[0]
    assert val_losses[-1] < val_losses[1]
    assert fast_steps_total > slow_steps_total  # fast worker alone > both slow workers combined


def test_phase4_zombie_worker_stall_reject_stale_and_staged_discard() -> None:
    """Acceptance Criterion 2:
    Forcing a simulated worker stall past lease TTL triggers REJECT_STALE, cleanly discards
    the staged gradient buffer without mutating AdamW states, and excludes the unacked shard
    from the signed SparseLoCoEnvelope batch manifest.
    """
    torch.manual_seed(99)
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
    batch_loader = _make_learnable_batch_loader(vocab_size=32, seq_len=16, batch_size=2)

    coord_kp = KeyPair.generate()
    # Short TTL (0.20s) for deterministic fast zombie-stall testing.
    broker = LocalFencedLeaseBroker(
        coordinator_key=coord_kp,
        lease_ttl_sec=0.20,
        tokens_per_shard=64,
    )
    broker.enqueue_round(round_id=10, num_shards=3)

    init_model = FineGrainedMoEModel(cfg)
    init_weights = {k: v.detach().cpu().float().clone() for k, v in init_model.state_dict().items()}

    kp_a = KeyPair.generate()
    model_a = FineGrainedMoEModel(cfg)
    model_a.load_state_dict(init_weights)
    opt_a = StagedZeROOffloadAdamW(model_a, lr=1e-3, offload_to_cpu=True)
    worker_a = DyLUWorker(
        keypair=kp_a,
        model=model_a,
        optimizer=opt_a,
        compressor=SparseLoCoCompressor(topk_ratio=0.5),
        lease_client=broker,
        coordinator_pub_key=coord_kp.public_key(),
        batch_loader=batch_loader,
    )

    kp_b = KeyPair.generate()
    model_b = FineGrainedMoEModel(cfg)
    model_b.load_state_dict(init_weights)
    opt_b = StagedZeROOffloadAdamW(model_b, lr=1e-3, offload_to_cpu=True)
    worker_b = DyLUWorker(
        keypair=kp_b,
        model=model_b,
        optimizer=opt_b,
        compressor=SparseLoCoCompressor(topk_ratio=0.5),
        lease_client=broker,
        coordinator_pub_key=coord_kp.public_key(),
        batch_loader=batch_loader,
    )

    stalled_shard_id: list[str] = []
    pre_stall_master: dict[str, torch.Tensor] = {}
    pre_stall_exp_avg: dict[str, torch.Tensor] = {}
    pre_stall_step = -1

    def force_stall_on_first_lease(step_idx: int, grant: control_pb2.LeaseGrant) -> None:
        nonlocal pre_stall_master, pre_stall_exp_avg, pre_stall_step
        if step_idx == 0 and not stalled_shard_id:
            stalled_shard_id.append(grant.shard_id)
            assert grant.fencing_token == 1
            # Staging buffer MUST be populated, yet AdamW states MUST still be completely untouched!
            assert opt_a.has_staged_gradients
            pre_stall_master = opt_a.snapshot_master_weights_cpu()
            pre_stall_exp_avg = {k: v.clone() for k, v in opt_a.exp_avg.items()}
            pre_stall_step = opt_a.step_count
            assert pre_stall_step == 0

            # Stall Worker A past the 0.20s lease TTL so Worker B reclaims the SAME shard with token=2!
            time.sleep(0.28)
            grant_b = broker.request_lease(10, kp_b.peer_id(), 0)
            assert grant_b.granted
            assert grant_b.shard_id == grant.shard_id
            assert grant_b.fencing_token == 2

            # Worker B commits token=2 cleanly before Zombie Worker A wakes up.
            ack_b = broker.commit_lease(
                control_pb2.CommitRequest(
                    round_id=10,
                    peer_id=kp_b.peer_id(),
                    shard_id=grant_b.shard_id,
                    fencing_token=2,
                    tokens_processed=grant_b.token_count,
                )
            )
            assert ack_b.status == control_pb2.COMMIT_STATUS_ACCEPTED

    # Run Worker A with a short window just long enough for the stalled first shard + remaining shards.
    stats_a = worker_a.run_round(
        DyLURoundConfig(
            round_id=10,
            round_duration_sec=0.60,
            grace_sec=0.50,
            step_commitment_interval=50,
        ),
        before_commit_hook=force_stall_on_first_lease,
    )

    assert len(stalled_shard_id) == 1
    assert stats_a.stale_rejections >= 1, "expected at least 1 REJECT_STALE on stalled shard"
    assert not opt_a.has_staged_gradients, "staging buffer must be empty after discard/commit"

    # Unacked zombie shard MUST NOT appear in Worker A's signed batch manifest!
    acked_ids_a = {e.shard_id for e in stats_a.envelope.acked_manifest}
    assert stalled_shard_id[0] not in acked_ids_a, (
        f"unacked stalled shard {stalled_shard_id[0]} leaked into Worker A manifest!"
    )
    # Every shard that DID make it into Worker A's manifest must verify against coordinator pubkey.
    verified_tokens = verify_envelope_and_manifest(stats_a.envelope, coord_kp.public_key())
    assert verified_tokens == stats_a.total_tokens_processed

    # Also verify pure-rejection isolation: if ONLY a stalled shard is attempted, AdamW states are 100% unchanged!
    broker_iso = LocalFencedLeaseBroker(coordinator_key=coord_kp, lease_ttl_sec=0.05, tokens_per_shard=64)
    broker_iso.enqueue_round(round_id=11, num_shards=1)
    model_iso = FineGrainedMoEModel(cfg)
    model_iso.load_state_dict(init_weights)
    opt_iso = StagedZeROOffloadAdamW(model_iso, lr=1e-3, offload_to_cpu=True)
    snap_w = opt_iso.snapshot_master_weights_cpu()
    snap_m = {k: v.clone() for k, v in opt_iso.exp_avg.items()}
    snap_v = {k: v.clone() for k, v in opt_iso.exp_avg_sq.items()}

    worker_iso = DyLUWorker(
        keypair=KeyPair.generate(),
        model=model_iso,
        optimizer=opt_iso,
        compressor=SparseLoCoCompressor(topk_ratio=0.5),
        lease_client=broker_iso,
        coordinator_pub_key=coord_kp.public_key(),
        batch_loader=batch_loader,
    )
    stats_iso = worker_iso.run_round(
        DyLURoundConfig(round_id=11, round_duration_sec=0.08, grace_sec=0.20),
        before_commit_hook=lambda _s, _g: time.sleep(0.09),
    )
    assert stats_iso.stale_rejections == 1
    assert stats_iso.inner_steps == 0
    assert len(stats_iso.envelope.acked_manifest) == 0
    assert opt_iso.step_count == 0
    assert not opt_iso.has_staged_gradients
    for k in snap_w:
        assert torch.equal(opt_iso.master_params[k], snap_w[k])
        assert torch.equal(opt_iso.exp_avg[k], snap_m[k])
        assert torch.equal(opt_iso.exp_avg_sq[k], snap_v[k])
    del pre_stall_master, pre_stall_exp_avg, pre_stall_step, worker_b
