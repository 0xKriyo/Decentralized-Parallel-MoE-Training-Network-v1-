"""Security and correctness regression tests for all Python plane audit findings."""

from __future__ import annotations

import pathlib
import struct
import subprocess
import time

import numpy as np
import pytest
import torch

from crypto import DOMAIN_COMMIT_ACK, DOMAIN_TOPLOC_PROOF, KeyPair, canonical_commit_ack_payload
from model import FineGrainedMoEModel, MoEConfig, save_deterministic_safetensors
from pipeline import (
    LocalFaultCoordinator,
    SharedPRFMaskCompressor,
    SubspaceProjectionCompressor,
    ThrottledPipelineBus,
    Tier3StatelessWorker,
    canonical_toploc_payload,
    run_4stage_1f1b_pipeline,
    sign_fault_report,
)
from proto import control_pb2, dataplane_pb2
from training import (
    LocalFencedLeaseBroker,
    OuterNesterovMerger,
    SparseLoCoCompressor,
    StagedZeROOffloadAdamW,
    decompress_chunks,
    sign_envelope,
)
from verification import (
    ByzantineOuterMerger,
    compare_parameter_states,
    ieee754_float32_ulp_distance,
    multi_krum_select,
    verify_toploc_proof,
)


def _signed_env(
    kp: KeyPair,
    coord_kp: KeyPair,
    round_id: int,
    shard_id: str,
    tokens: int,
    w0: dict[str, torch.Tensor],
    wh: dict[str, torch.Tensor],
    expert_group_id: int = 1,
) -> dataplane_pb2.SparseLoCoEnvelope:
    comp = SparseLoCoCompressor(topk_ratio=0.5)
    chunks = comp.compress_pseudo_gradients(w0, wh)
    ack_payload = canonical_commit_ack_payload(round_id, kp.peer_id(), shard_id, 1, tokens)
    sig = coord_kp.sign_domain(DOMAIN_COMMIT_ACK, ack_payload)
    env = dataplane_pb2.SparseLoCoEnvelope(
        round_id=round_id,
        expert_group_id=expert_group_id,
        sender_peer_id=kp.peer_id(),
        sender_pub_key=kp.public_key(),
        total_tokens_processed=tokens,
        inner_steps=1,
        compressed_deltas=chunks,
        acked_manifest=[
            dataplane_pb2.AckedShardManifestEntry(
                shard_id=shard_id, fencing_token=1, tokens_processed=tokens, coordinator_sig=sig
            )
        ],
        created_unix_ms=int(time.time() * 1000),
    )
    return sign_envelope(kp, env)


def test_lease_broker_blocks_token_weight_inflation() -> None:
    coord_kp = KeyPair.generate()
    broker = LocalFencedLeaseBroker(coord_kp, lease_ttl_sec=5.0, tokens_per_shard=256)
    broker.enqueue_round(1, num_shards=1)
    peer_kp = KeyPair.generate()
    grant = broker.request_lease(1, peer_kp.peer_id(), 0)
    assert grant.granted

    ack = broker.commit_lease(
        control_pb2.CommitRequest(
            round_id=1,
            peer_id=peer_kp.peer_id(),
            shard_id=grant.shard_id,
            fencing_token=grant.fencing_token,
            tokens_processed=999_999_999,
        )
    )
    assert ack.status == control_pb2.COMMIT_STATUS_REJECT_INVALID


def test_zero_offload_rejects_nan_and_inf_gradients_without_corrupting_weights() -> None:
    cfg = MoEConfig(vocab_size=16, d_model=16, n_heads=2, n_layers=1, num_experts=2, top_k=1, expert_hidden_dim=16, max_seq_len=8)
    model = FineGrainedMoEModel(cfg)
    opt = StagedZeROOffloadAdamW(model, lr=1e-3, offload_to_cpu=True)
    snap = opt.snapshot_master_weights_cpu()

    for bad_val in (float("nan"), float("inf")):
        for p in model.parameters():
            p.grad = torch.full_like(p, bad_val)
        opt.stage_gradients_from_model()
        with pytest.raises(ValueError, match="non-finite"):
            opt.commit_staged_step()
        assert opt.step_count == 0
        for k, v in snap.items():
            assert torch.equal(opt.master_params[k], v)


def test_sparseloco_decompress_rejects_oom_oob_and_nan() -> None:
    shapes = {"w": torch.Size([4, 4])}
    # 1. Inflated total_elements (16 GiB OOM DoS attempt)
    bad_total = dataplane_pb2.SparseLoCoChunk(
        tensor_name="w",
        total_elements=0xFFFF_FFFF,
        topk_count=1,
        indices_bytes=struct.pack("<I", 0),
        quantized_2bit_values=b"\x00",
        scale_factor=1.0,
        zero_point=0.0,
    )
    with pytest.raises(ValueError, match="total_elements"):
        decompress_chunks([bad_total], shapes)

    # 2. Out-of-bounds index
    bad_idx = dataplane_pb2.SparseLoCoChunk(
        tensor_name="w",
        total_elements=16,
        topk_count=1,
        indices_bytes=struct.pack("<I", 99),
        quantized_2bit_values=b"\x00",
        scale_factor=1.0,
        zero_point=0.0,
    )
    with pytest.raises(ValueError, match="out of bounds"):
        decompress_chunks([bad_idx], shapes)

    # 3. NaN scale_factor
    bad_nan = dataplane_pb2.SparseLoCoChunk(
        tensor_name="w",
        total_elements=16,
        topk_count=1,
        indices_bytes=struct.pack("<I", 0),
        quantized_2bit_values=b"\x00",
        scale_factor=float("nan"),
        zero_point=0.0,
    )
    with pytest.raises(ValueError, match="non-finite"):
        decompress_chunks([bad_nan], shapes)


def test_multi_krum_blocks_nan_poisoning_sybil_split_replay_and_malformed_dos() -> None:
    # 1. Direct multi_krum_select rejects NaN vector without poisoning honest peers' Krum scores!
    honest_vecs = [torch.ones(16) * (1.0 + 0.01 * i) for i in range(4)]
    nan_vec = torch.full((16,), float("nan"))
    sel = multi_krum_select(honest_vecs + [nan_vec], num_byzantine=1)
    assert 4 in sel.rejected_indices
    assert sel.selected_indices == [0, 1, 2, 3]

    # 2. ByzantineOuterMerger drops wrong-round replay, Sybil duplicate-peer vote split, and malformed envelopes cleanly!
    coord_kp = KeyPair.generate()
    w0 = {"a": torch.zeros(8), "b": torch.zeros(8)}
    wh = {"a": torch.full((8,), -0.1), "b": torch.full((8,), -0.1)}
    kps = [KeyPair.generate() for _ in range(4)]
    honest_envs = [_signed_env(kp, coord_kp, 5, f"s-{i}", 64, w0, wh) for i, kp in enumerate(kps)]

    # Attacker tries: (a) old round replay, (b) Sybil second envelope from kps[0], (c) missing tensor chunk
    replay_env = _signed_env(KeyPair.generate(), coord_kp, 4, "s-old", 64, w0, wh)
    sybil_env = _signed_env(kps[0], coord_kp, 5, "s-sybil", 64, w0, wh)
    malformed_env = _signed_env(KeyPair.generate(), coord_kp, 5, "s-bad", 64, w0, wh)
    del malformed_env.compressed_deltas[-1]
    sign_envelope(KeyPair.generate(), malformed_env)

    merger = ByzantineOuterMerger(w0, outer_lr=0.5, outer_momentum=0.0, num_byzantine=1, trim_count=1)
    report = merger.merge_envelopes(
        honest_envs + [replay_env, sybil_env, malformed_env],
        coordinator_pub_key=coord_kp.public_key(),
        expected_round_id=5,
        expected_expert_group_id=1,
    )
    assert set(report.accepted_peer_ids) == {kp.peer_id() for kp in kps}
    for v in report.merge_result.master_weights.values():
        assert torch.isfinite(v).all()

    # OuterNesterovMerger also rejects cross-round replay & duplicate peer envelopes!
    plain = OuterNesterovMerger(w0)
    with pytest.raises(ValueError, match="round_id"):
        plain.merge_envelopes([replay_env], coord_kp.public_key(), expected_round_id=5)


def test_replay_ulp_math_and_nan_cheat_detection() -> None:
    # Exact ULP distance across -0.0 / +0.0 MUST be 0 (not 2^32!).
    d_zero = ieee754_float32_ulp_distance(np.array([-0.0], dtype=np.float32), np.array([0.0], dtype=np.float32))
    assert int(d_zero[0]) == 0
    # -min_subnormal to +min_subnormal MUST be 2 ULPs!
    tiny = np.nextafter(np.float32(0.0), np.float32(1.0))
    d_tiny = ieee754_float32_ulp_distance(np.array([-tiny], dtype=np.float32), np.array([tiny], dtype=np.float32))
    assert int(d_tiny[0]) == 2

    # NaN weights MUST FAIL compare_parameter_states (within_tolerance=False)!
    exp = {"w": torch.ones(4)}
    obs_nan = {"w": torch.tensor([1.0, float("nan"), 1.0, 1.0])}
    m = compare_parameter_states(exp, obs_nan)
    assert not m.within_tolerance

    # Missing tensor key MUST FAIL!
    assert not compare_parameter_states(exp, {}).within_tolerance


def test_toploc_rejects_nan_coefficients_and_topk_downgrade() -> None:
    cfg = MoEConfig(vocab_size=32, d_model=32, n_heads=2, n_layers=1, num_experts=2, top_k=1, expert_hidden_dim=32, max_seq_len=32)
    model = FineGrainedMoEModel(cfg)
    kp = KeyPair.generate()
    res = Tier3StatelessWorker(kp, model).run_until(round_id=1, deadline_monotonic=time.monotonic() + 5.0, max_tasks=1)
    valid = res.proofs[0]
    assert verify_toploc_proof(valid, model, expected_round_id=1).passed

    # 1. NaN polynomial coefficient MUST fail!
    nan_proof = dataplane_pb2.TOPLOCProof()
    nan_proof.CopyFrom(valid)
    nan_arr = np.frombuffer(nan_proof.poly_coefficients[0], dtype="<f4").copy()
    nan_arr[0] = np.nan
    nan_proof.poly_coefficients[0] = nan_arr.tobytes()
    nan_proof.worker_sig = kp.sign_domain(DOMAIN_TOPLOC_PROOF, canonical_toploc_payload(nan_proof))
    assert not verify_toploc_proof(nan_proof, model).passed

    # 2. Downgrading top_k from 8 to 1 MUST fail!
    down_proof = dataplane_pb2.TOPLOCProof()
    down_proof.CopyFrom(valid)
    del down_proof.topk_indices[1:]
    del down_proof.poly_coefficients[1:]
    down_proof.worker_sig = kp.sign_domain(DOMAIN_TOPLOC_PROOF, canonical_toploc_payload(down_proof))
    assert not verify_toploc_proof(down_proof, model).passed

    # 3. Malformed coefficient byte length (not multiple of 4) MUST return passed=False cleanly (no crash)!
    bad_len = dataplane_pb2.TOPLOCProof()
    bad_len.CopyFrom(valid)
    bad_len.poly_coefficients[0] = b"\x01\x02\x03"
    bad_len.worker_sig = kp.sign_domain(DOMAIN_TOPLOC_PROOF, canonical_toploc_payload(bad_len))
    assert not verify_toploc_proof(bad_len, model).passed


def test_pipeline_compressor_rejects_malformed_frames_and_boundary_griefing() -> None:
    sub = SubspaceProjectionCompressor(b"seed" * 8, pipeline_id=1, rank=4)
    prf = SharedPRFMaskCompressor(b"seed" * 8, pipeline_id=1, keep_ratio=0.25)

    nan_frame = dataplane_pb2.PipelineFrame(
        original_shape=[2, 4, 16],
        compressed_rank=4,
        payload=struct.pack("<f", float("nan")) + bytes(2 * 4 * 4),
    )
    with pytest.raises(ValueError, match="non-finite"):
        sub.decompress(nan_frame)
    with pytest.raises(ValueError, match="non-finite"):
        prf.decompress(nan_frame)

    zero_rank = dataplane_pb2.PipelineFrame(
        original_shape=[2, 4, 16],
        compressed_rank=0,
        payload=struct.pack("<f", 1.0),
    )
    with pytest.raises(ValueError, match="compressed_rank"):
        sub.decompress(zero_rank)
    with pytest.raises(ValueError, match="compressed_rank"):
        prf.decompress(zero_rank)

    # LocalFaultCoordinator blocks unilateral boundary stage penalty.
    kps = [KeyPair.generate() for _ in range(4)]
    fc = LocalFaultCoordinator([(kp.peer_id(), kp.public_key()) for kp in kps])
    fr = sign_fault_report(kps[1], round_id=1, pipeline_id=1, reporter_stage_index=1, accused_peer_id=kps[0].peer_id(), accused_stage_index=0)
    ack = fc.report_fault(fr)
    assert ack.accepted and ack.spillover_to_tier3 and not ack.penalty_applied
    assert fc.scores[kps[0].peer_id()] == 0.30


def test_atomic_safetensors_and_apply_tc_input_validation(tmp_path: pathlib.Path) -> None:
    ckpt = tmp_path / "atomic.safetensors"
    digest = save_deterministic_safetensors({"w": torch.ones(4, 4)}, ckpt)
    assert len(digest) == 64
    assert not list(tmp_path.glob(".tmp-*")), "no leftover temp files after atomic replace"

    # apply_tc.sh rejects shell injection in --iface and --drop-pct!
    script = pathlib.Path(__file__).resolve().parents[2] / "sim" / "netem" / "apply_tc.sh"
    bad_iface = subprocess.run(
        ["bash", str(script), "--dry-run", "--iface", "eth0;id"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_iface.returncode != 0
    bad_drop = subprocess.run(
        ["bash", str(script), "--dry-run", "--drop-pct", "1;id"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_drop.returncode != 0
