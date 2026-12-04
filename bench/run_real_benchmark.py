#!/usr/bin/env python3
"""Real-Hardware RTX 3060 TinyStories Benchmark Harness (`make bench-gpu`).

Runs two apples-to-apples experiments on the EXACT SAME total token budget
using the `MoEConfig.rtx3060_50m()` (~51.1M param, 8 experts/layer, Top-2, seq_len=512)
model and deterministic TinyStories BPE-4096 micro-shards:

  (a) Centralized Single-GPU Baseline:
      - Standard `torch.optim.AdamW` + BF16 autocast on RTX 3060 CUDA.
      - Evaluated at the exact same cumulative token milestones as (b).

  (b) Hybrid Decentralized Cluster (16 outer DyLU rounds):
      - 1 live CUDA RTX 3060 Tier 1/2 worker (BF16 autocast + pinned DDR4 ZeRO-Offload)
      - 2 slower CPU workers (FP32/CPU + ZeRO-Offload)
      - Real 3-node Go HashiCorp Raft + mTLS 1.3 gRPC Coordinator (`sim-control`)
      - 3 real Rust `mesh-daemon` sidecars communicating over live Iroh QUIC + 0600 UDS
      - Real fenced micro-shard leases, SparseLoCo (2-bit Top-k on experts + dense BF16 on
        router/RMSNorm + group-scoped error feedback), Outer Nesterov + norm clipping.

Outputs `bench/results/rtx3060_benchmark_report.json`.
"""

from __future__ import annotations

import argparse
import gc
import json
import math
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import torch
import torch.nn.functional as F

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKER_SRC = ROOT / "worker" / "src"
WORKER_PROTO = ROOT / "worker" / "src" / "proto"
for p in (str(ROOT), str(WORKER_SRC), str(WORKER_PROTO)):
    if p not in sys.path:
        sys.path.insert(0, p)

from agent.clients import CoordinatorGRPCClient, MeshDaemonUDSClient
from bench.dataset import MicroShardDataset, build_or_load_tinystories_shards
from crypto import KeyPair
from model.moe import FineGrainedMoEModel, MoEConfig
from proto import dataplane_pb2
from training.dylu import DyLURoundConfig, DyLURoundStats, DyLUWorker
from training.sparseloco import OuterNesterovMerger, SparseLoCoCompressor
from training.zero_offload import StagedZeROOffloadAdamW


def _http_post(base_url: str, path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _mesh_admin_cmd(admin_addr: str, payload: dict) -> dict:
    host, port_s = admin_addr.rsplit(":", 1)
    with socket.create_connection((host, int(port_s)), timeout=10.0) as s:
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.decode("utf-8"))


def _read_proc_mem_mb(pid: int) -> tuple[float, float]:
    """Return (VmRSS_mb, VmHWM_mb) from /proc/<pid>/status."""
    rss_kb = 0.0
    hwm_kb = 0.0
    try:
        text = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith("VmRSS:"):
                rss_kb = float(line.split()[1])
            elif line.startswith("VmHWM:"):
                hwm_kb = float(line.split()[1])
    except OSError:
        pass
    return rss_kb / 1024.0, hwm_kb / 1024.0


def _ensure_binaries() -> tuple[pathlib.Path, pathlib.Path]:
    go_bin = ROOT / "control-plane" / "bin" / "sim-control"
    go_bin.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["mise", "exec", "--", "go", "build", "-o", str(go_bin), "./cmd/sim-control"],
        cwd=ROOT / "control-plane",
        check=True,
    )
    subprocess.run(
        ["mise", "exec", "--", "cargo", "build", "--offline", "-p", "mesh-daemon", "--bin", "mesh-daemon"],
        cwd=ROOT / "data-plane",
        check=True,
    )
    rust_bin = ROOT / "data-plane" / "target" / "debug" / "mesh-daemon"
    return go_bin, rust_bin


@torch.no_grad()
def _evaluate_validation(
    model: FineGrainedMoEModel,
    val_batches: list[tuple[torch.Tensor, torch.Tensor]],
    device: torch.device,
    use_amp: bool,
) -> dict[str, float]:
    was_training = model.training
    model.eval()
    total_ce = 0.0
    total_aux = 0.0
    entropies: list[float] = []
    min_fracs: list[float] = []
    max_fracs: list[float] = []

    for x, y in val_batches:
        xd = x.to(device, non_blocking=(device.type == "cuda"))
        yd = y.to(device, non_blocking=(device.type == "cuda"))
        if use_amp and device.type == "cuda":
            with torch.amp.autocast(device_type="cuda", dtype=torch.bfloat16):
                logits, _, aux_loss = model(xd, targets=yd)
        else:
            logits, _, aux_loss = model(xd, targets=yd)
        ce = F.cross_entropy(logits.float().reshape(-1, logits.size(-1)), yd.reshape(-1))
        total_ce += float(ce.item())
        total_aux += float(aux_loss.item())
        rs = model.router_utilization_stats()
        entropies.append(float(rs["mean_entropy"]))
        min_fracs.append(float(rs["min_expert_frac"]))
        max_fracs.append(float(rs["max_expert_frac"]))

    if device.type == "cuda":
        torch.cuda.synchronize(device)
    if was_training:
        model.train()

    n = max(1, len(val_batches))
    mean_ce = total_ce / n
    ppl = math.exp(min(mean_ce, 20.0))
    return {
        "val_ce_loss": round(mean_ce, 5),
        "val_perplexity": round(ppl, 4),
        "val_aux_loss": round(total_aux / n, 5),
        "router_entropy": round(sum(entropies) / n, 5),
        "min_expert_frac": round(min(min_fracs) if min_fracs else 0.0, 5),
        "max_expert_frac": round(max(max_fracs) if max_fracs else 0.0, 5),
    }


def _run_decentralized_experiment(
    cfg: MoEConfig,
    init_weights: dict[str, torch.Tensor],
    dataset: MicroShardDataset,
    val_batches: list[tuple[torch.Tensor, torch.Tensor]],
    rounds: int,
    round_duration_sec: float,
    tokens_per_shard: int,
    inner_lr: float,
    outer_lr: float,
    outer_momentum: float,
    topk_ratio: float,
    max_outer_delta_norm: float,
    gpu_device: torch.device,
) -> dict:
    go_bin, rust_bin = _ensure_binaries()
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="dmoe-rtx3060-bench-"))
    raft_proc: subprocess.Popen[str] | None = None
    mesh_procs: list[subprocess.Popen[str]] = []
    coord_clients: list[CoordinatorGRPCClient] = []
    mesh_clients: list[MeshDaemonUDSClient] = []

    try:
        # 1. Launch real 3-node Go HashiCorp Raft + mTLS 1.3 Coordinator.
        raft_proc = subprocess.Popen(
            [
                str(go_bin),
                "--lease-ttl=30s",
                "--probation-rounds=0",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert raft_proc.stdout is not None
        ready = json.loads(raft_proc.stdout.readline().strip())
        http_url = f"http://{ready['addr']}"
        grpc_mtls_addr = ready["grpc_mtls_addr"]
        coord_pub_hex = ready["coord_pub_key_hex"]
        coord_pub_bytes = bytes.fromhex(coord_pub_hex)

        # 2. Launch 3 real Rust `mesh-daemon` sidecars (1 RTX 3060 GPU + 2 CPU workers).
        worker_specs = [
            {"name": "gpu-tier1-rtx3060", "device": gpu_device, "use_amp": True},
            {"name": "cpu-worker-1", "device": torch.device("cpu"), "use_amp": False},
            {"name": "cpu-worker-2", "device": torch.device("cpu"), "use_amp": False},
        ]
        nodes: list[dict] = []
        for idx, spec in enumerate(worker_specs):
            kp = KeyPair.generate()
            wdir = workdir / spec["name"]
            wdir.mkdir(parents=True, exist_ok=True)

            cert_resp = _http_post(http_url, "/issue_worker_cert", {"seed_hex": kp.seed().hex()})
            ca_file = wdir / "ca.pem"
            cert_file = wdir / "client.pem"
            key_file = wdir / "client.key"
            ca_file.write_text(cert_resp["ca_pem"], encoding="utf-8")
            cert_file.write_text(cert_resp["cert_pem"], encoding="utf-8")
            key_file.write_text(cert_resp["key_pem"], encoding="utf-8")

            uds_path = wdir / "mesh.sock"
            ckpt_dir = wdir / "checkpoints"
            mesh_env = {
                **os.environ,
                "DMOE_COORD_PUBKEY_HEX": coord_pub_hex,
                "DMOE_MESH_UDS": str(uds_path),
                "DMOE_MESH_STORAGE": str(wdir / "dag"),
                "DMOE_CHECKPOINT_DIR": str(ckpt_dir),
                "DMOE_SIM_ADMIN_ADDR": "127.0.0.1:0",
                "DMOE_ENABLE_RELAY": "0",
            }
            mp = subprocess.Popen(
                [str(rust_bin)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=mesh_env,
            )
            mesh_procs.append(mp)
            assert mp.stdout is not None
            mesh_ready = json.loads(mp.stdout.readline().strip())

            c_client = CoordinatorGRPCClient(
                target=grpc_mtls_addr,
                keypair=kp,
                ca_cert_pem=cert_resp["ca_pem"].encode("utf-8"),
                client_cert_pem=cert_resp["cert_pem"].encode("utf-8"),
                client_key_pem=cert_resp["key_pem"].encode("utf-8"),
                timeout_sec=30.0,
            )
            coord_clients.append(c_client)

            m_client = MeshDaemonUDSClient(str(uds_path), timeout_sec=60.0)
            mesh_clients.append(m_client)

            # Instantiate worker model + pinned DDR4 ZeRO-Offload AdamW.
            model = FineGrainedMoEModel(cfg)
            if spec["device"].type == "cuda":
                model = model.to(device=spec["device"], dtype=torch.bfloat16)
                compute_dtype = torch.bfloat16
            else:
                model = model.to(device=spec["device"], dtype=torch.float32)
                compute_dtype = torch.float32

            opt = StagedZeROOffloadAdamW(
                model,
                lr=inner_lr,
                betas=(0.9, 0.95),
                weight_decay=0.01,
                max_grad_norm=1.0,
                offload_to_cpu=True,
                compute_dtype=compute_dtype,
            )
            opt.load_master_weights(init_weights)
            comp = SparseLoCoCompressor(topk_ratio=topk_ratio)
            batch_size = max(1, tokens_per_shard // cfg.max_seq_len)
            train_loader = dataset.make_batch_loader(batch_size=batch_size, seq_len=cfg.max_seq_len)
            dylu_worker = DyLUWorker(
                keypair=kp,
                model=model,
                optimizer=opt,
                compressor=comp,
                lease_client=c_client,
                coordinator_pub_key=coord_pub_bytes,
                batch_loader=train_loader,
                device=spec["device"],
            )

            nodes.append(
                {
                    **spec,
                    "kp": kp,
                    "mesh_ready": mesh_ready,
                    "coord_client": c_client,
                    "mesh_client": m_client,
                    "model": model,
                    "optimizer": opt,
                    "compressor": comp,
                    "worker": dylu_worker,
                }
            )

        # Wire all 3 Rust mesh-daemons in expert_group_id=0 over live Iroh QUIC!
        all_addrs = [n["mesh_ready"]["endpoint_addr"] for n in nodes]
        for i, n in enumerate(nodes):
            admin_addr = n["mesh_ready"]["admin_addr"]
            for j, addr in enumerate(all_addrs):
                if i != j:
                    _mesh_admin_cmd(admin_addr, {"cmd": "register_peer", "addr": addr})
            _mesh_admin_cmd(
                admin_addr,
                {"cmd": "set_delta_group_peers", "expert_group_id": 0, "addrs": all_addrs},
            )

        def _snapshot_mesh_bytes() -> dict[str, int]:
            totals = {
                "gossip_bytes_sent": 0,
                "gossip_bytes_recv": 0,
                "delta_bytes_sent": 0,
                "delta_bytes_recv": 0,
                "sth_bytes_sent": 0,
                "sth_bytes_recv": 0,
                "envelopes_deduped": 0,
            }
            for n in nodes:
                info = _mesh_admin_cmd(n["mesh_ready"]["admin_addr"], {"cmd": "info"})
                for k in totals:
                    totals[k] += int(info.get(k, 0))
            return totals

        # 3. Reset GPU peak VRAM stats and evaluate Round 0 baseline.
        if gpu_device.type == "cuda":
            torch.cuda.empty_cache()
            torch.cuda.reset_peak_memory_stats(gpu_device)

        gpu_node = nodes[0]
        merger = OuterNesterovMerger(
            init_weights,
            outer_lr=outer_lr,
            outer_momentum=outer_momentum,
            max_outer_delta_norm=max_outer_delta_norm,
        )
        init_eval = _evaluate_validation(gpu_node["model"], val_batches, gpu_device, use_amp=True)
        print(
            f"[decentralized] round=00 tokens=0 "
            f"val_ce={init_eval['val_ce_loss']:.4f} val_ppl={init_eval['val_perplexity']:.2f} "
            f"router_entropy={init_eval['router_entropy']:.4f}",
            flush=True,
        )

        # Keep CPU threads modest so the 2 CPU workers don't starve GPU's ZeRO-Offload CPU AdamW.
        prev_threads = torch.get_num_threads()
        torch.set_num_threads(max(2, min(4, (os.cpu_count() or 4) // 2)))

        round_history: list[dict] = []
        cumulative_tokens = 0
        total_compute_sec = 0.0
        total_zero_offload_sec = 0.0
        total_compression_sec = 0.0
        total_quic_gossip_sec = 0.0
        total_outer_merge_sec = 0.0
        total_eval_sec = 0.0
        prev_mesh = _snapshot_mesh_bytes()
        t_exp_start = time.monotonic()

        try:
            for r in range(1, rounds + 1):
                # Enqueue plenty of fresh deterministic micro-shards on Go Raft for this round.
                _http_post(
                    http_url,
                    "/enqueue_shards",
                    {
                        "round_id": r,
                        "count": 256,
                        "base_offset": cumulative_tokens,
                        "tokens_per_shard": tokens_per_shard,
                    },
                )
                latest_sth = nodes[0]["coord_client"].get_signed_tree_head()

                # Sync latest merged master weights onto all 3 workers.
                for n in nodes:
                    n["optimizer"].load_master_weights(merger.master_weights)

                # Open real SubscribeDeltas streams on all 3 mesh-daemons BEFORE round gossip.
                received_by_node: dict[str, list[dataplane_pb2.SparseLoCoEnvelope]] = {
                    n["name"]: [] for n in nodes
                }
                sub_streams: list[object] = []
                sub_stop = threading.Event()

                def _sub_loop(node_dict: dict) -> None:
                    try:
                        stream = node_dict["mesh_client"].subscribe_deltas(
                            round_id=r, expert_group_id=0
                        )
                        sub_streams.append(stream)
                        for resp in stream:
                            if sub_stop.is_set():
                                return
                            if resp.HasField("envelope"):
                                received_by_node[node_dict["name"]].append(resp.envelope)
                    except Exception:
                        return

                sub_threads = [
                    threading.Thread(target=_sub_loop, args=(n,), daemon=True) for n in nodes
                ]
                for th in sub_threads:
                    th.start()
                time.sleep(0.08)

                # Run 1 CUDA RTX 3060 worker + 2 CPU workers CONCURRENTLY over the same DyLU window!
                def _run_worker(node_dict: dict) -> DyLURoundStats:
                    return node_dict["worker"].run_round(
                        DyLURoundConfig(
                            round_id=r,
                            expert_group_id=0,
                            round_duration_sec=round_duration_sec,
                            grace_sec=max(4.0, round_duration_sec),
                            step_commitment_interval=50,
                            base_checkpoint_blake3=f"blake3:round-{r-1}",
                            use_amp=bool(node_dict["use_amp"]),
                            amp_dtype=torch.bfloat16,
                        ),
                        latest_sth=latest_sth,
                    )

                with ThreadPoolExecutor(max_workers=len(nodes)) as pool:
                    futures = [pool.submit(_run_worker, n) for n in nodes]
                    worker_stats: list[DyLURoundStats] = [f.result() for f in futures]

                # Gossip every worker's SparseLoCoEnvelope over REAL Iroh QUIC!
                t_quic = time.monotonic()
                for n, st in zip(nodes, worker_stats):
                    n["mesh_client"].gossip_delta(st.envelope)

                # Wait until gpu-tier1-rtx3060 receives both CPU peers' envelopes over live QUIC.
                expected_remote = len(nodes) - 1
                quic_deadline = time.monotonic() + 20.0
                while time.monotonic() < quic_deadline:
                    got_peers = {
                        e.sender_peer_id
                        for e in received_by_node[gpu_node["name"]]
                        if e.sender_peer_id != gpu_node["kp"].peer_id()
                    }
                    if len(got_peers) >= expected_remote:
                        break
                    time.sleep(0.05)
                quic_gossip_sec = time.monotonic() - t_quic

                sub_stop.set()
                for s in sub_streams:
                    cancel = getattr(s, "cancel", None)
                    if callable(cancel):
                        try:
                            cancel()
                        except Exception:
                            pass
                for th in sub_threads:
                    th.join(timeout=1.0)

                # Assemble envelopes strictly from local GPU envelope + QUIC-received peer envelopes.
                quic_peer_envs: dict[str, dataplane_pb2.SparseLoCoEnvelope] = {}
                for env in received_by_node[gpu_node["name"]]:
                    if env.sender_peer_id != gpu_node["kp"].peer_id():
                        quic_peer_envs[env.sender_peer_id] = env
                if len(quic_peer_envs) < expected_remote:
                    raise RuntimeError(
                        f"round {r}: expected {expected_remote} QUIC peer envelopes, got {len(quic_peer_envs)}"
                    )
                round_envelopes = [worker_stats[0].envelope] + list(quic_peer_envs.values())

                # Outer Nesterov merge with global pseudo-gradient norm clipping.
                t_merge = time.monotonic()
                merge_res = merger.merge_envelopes(
                    round_envelopes,
                    coordinator_pub_key=coord_pub_bytes,
                    expected_round_id=r,
                    expected_expert_group_id=0,
                )
                outer_merge_sec = time.monotonic() - t_merge

                # Evaluate merged model on held-out TinyStories validation shards on RTX 3060.
                t_eval = time.monotonic()
                gpu_node["optimizer"].load_master_weights(merge_res.master_weights)
                ev = _evaluate_validation(gpu_node["model"], val_batches, gpu_device, use_amp=True)
                eval_sec = time.monotonic() - t_eval

                cur_mesh = _snapshot_mesh_bytes()
                round_delta_wire_bytes = (
                    (cur_mesh["delta_bytes_sent"] - prev_mesh["delta_bytes_sent"])
                    + (cur_mesh["delta_bytes_recv"] - prev_mesh["delta_bytes_recv"])
                )
                round_sth_wire_bytes = (
                    (cur_mesh["sth_bytes_sent"] - prev_mesh["sth_bytes_sent"])
                    + (cur_mesh["sth_bytes_recv"] - prev_mesh["sth_bytes_recv"])
                )
                round_total_wire_bytes = (
                    (cur_mesh["gossip_bytes_sent"] - prev_mesh["gossip_bytes_sent"])
                    + (cur_mesh["gossip_bytes_recv"] - prev_mesh["gossip_bytes_recv"])
                )
                prev_mesh = cur_mesh

                # Wall-clock breakdown for the critical path (GPU worker drives round pace).
                gpu_st = worker_stats[0]
                round_compute_sec = gpu_st.compute_sec
                round_offload_sec = gpu_st.offload_sec
                round_compress_sec = max(st.compress_sec for st in worker_stats)

                total_compute_sec += round_compute_sec
                total_zero_offload_sec += round_offload_sec
                total_compression_sec += round_compress_sec
                total_quic_gossip_sec += quic_gossip_sec
                total_outer_merge_sec += outer_merge_sec
                total_eval_sec += eval_sec

                round_tokens = sum(st.total_tokens_processed for st in worker_stats)
                cumulative_tokens += round_tokens
                steps_per_worker = {
                    n["name"]: int(st.inner_steps) for n, st in zip(nodes, worker_stats)
                }
                tokens_per_worker = {
                    n["name"]: int(st.total_tokens_processed) for n, st in zip(nodes, worker_stats)
                }
                min_steps = min(steps_per_worker.values())
                max_steps = max(steps_per_worker.values())
                step_skew = round(max_steps / max(1, min_steps), 2)
                mean_train_entropy = sum(
                    st.mean_router_entropy for st in worker_stats if st.inner_steps > 0
                ) / max(1, sum(1 for st in worker_stats if st.inner_steps > 0))

                envelope_sizes = [len(st.envelope.SerializeToString()) for st in worker_stats]
                peak_vram_alloc_mb = (
                    torch.cuda.max_memory_allocated(gpu_device) / (1024.0 * 1024.0)
                    if gpu_device.type == "cuda"
                    else 0.0
                )
                peak_vram_res_mb = (
                    torch.cuda.max_memory_reserved(gpu_device) / (1024.0 * 1024.0)
                    if gpu_device.type == "cuda"
                    else 0.0
                )

                rec = {
                    "round_id": r,
                    "round_tokens": round_tokens,
                    "cumulative_tokens": cumulative_tokens,
                    "steps_per_worker": steps_per_worker,
                    "tokens_per_worker": tokens_per_worker,
                    "dylu_step_skew_ratio": step_skew,
                    "val_ce_loss": ev["val_ce_loss"],
                    "val_perplexity": ev["val_perplexity"],
                    "val_aux_loss": ev["val_aux_loss"],
                    "router_entropy_val": ev["router_entropy"],
                    "router_entropy_train": round(mean_train_entropy, 5),
                    "min_expert_frac": ev["min_expert_frac"],
                    "max_expert_frac": ev["max_expert_frac"],
                    "raw_outer_norm": round(float(merge_res.raw_outer_norm), 5),
                    "clipped_outer_norm": round(float(merge_res.clipped_outer_norm), 5),
                    "avg_envelope_bytes": int(sum(envelope_sizes) / len(envelope_sizes)),
                    "quic_delta_wire_bytes": round_delta_wire_bytes,
                    "quic_sth_wire_bytes": round_sth_wire_bytes,
                    "quic_total_wire_bytes": round_total_wire_bytes,
                    "compute_sec": round(round_compute_sec, 4),
                    "zero_offload_sec": round(round_offload_sec, 4),
                    "compression_sec": round(round_compress_sec, 4),
                    "quic_gossip_sec": round(quic_gossip_sec, 4),
                    "outer_merge_sec": round(outer_merge_sec, 4),
                    "peak_vram_allocated_mb": round(peak_vram_alloc_mb, 2),
                    "peak_vram_reserved_mb": round(peak_vram_res_mb, 2),
                }
                round_history.append(rec)
                print(
                    f"[decentralized] round={r:02d}/{rounds} cum_tok={cumulative_tokens:7d} "
                    f"steps={steps_per_worker} skew={step_skew:.1f}x "
                    f"val_ce={ev['val_ce_loss']:.4f} val_ppl={ev['val_perplexity']:7.2f} "
                    f"H_router={ev['router_entropy']:.4f} "
                    f"wire={round_delta_wire_bytes / (1024*1024):.2f}MB "
                    f"vram_res={peak_vram_res_mb:.0f}MB",
                    flush=True,
                )
        finally:
            torch.set_num_threads(prev_threads)

        wall_clock_sec = time.monotonic() - t_exp_start
        final_mesh = _snapshot_mesh_bytes()
        peak_vram_alloc_mb = (
            torch.cuda.max_memory_allocated(gpu_device) / (1024.0 * 1024.0)
            if gpu_device.type == "cuda"
            else 0.0
        )
        peak_vram_res_mb = (
            torch.cuda.max_memory_reserved(gpu_device) / (1024.0 * 1024.0)
            if gpu_device.type == "cuda"
            else 0.0
        )
        self_rss_mb, self_hwm_mb = _read_proc_mem_mb(os.getpid())
        daemons_hwm_mb = 0.0
        for proc in [raft_proc, *mesh_procs]:
            if proc is not None and proc.poll() is None:
                _, hwm = _read_proc_mem_mb(proc.pid)
                daemons_hwm_mb += hwm

        return {
            "rounds": rounds,
            "workers": [
                {"name": n["name"], "device": str(n["device"]), "zero_offload": True}
                for n in nodes
            ],
            "initial_eval": init_eval,
            "total_tokens": cumulative_tokens,
            "final_val_ce_loss": round_history[-1]["val_ce_loss"],
            "final_val_perplexity": round_history[-1]["val_perplexity"],
            "mean_router_entropy": round(
                sum(r["router_entropy_val"] for r in round_history) / len(round_history), 5
            ),
            "peak_vram_allocated_mb": round(peak_vram_alloc_mb, 2),
            "peak_vram_reserved_mb": round(peak_vram_res_mb, 2),
            "peak_host_ram_python_mb": round(self_hwm_mb, 2),
            "peak_host_ram_daemons_mb": round(daemons_hwm_mb, 2),
            "peak_host_ram_total_mb": round(self_hwm_mb + daemons_hwm_mb, 2),
            "current_host_ram_python_mb": round(self_rss_mb, 2),
            "total_quic_delta_wire_bytes": final_mesh["delta_bytes_sent"] + final_mesh["delta_bytes_recv"],
            "total_quic_sth_wire_bytes": final_mesh["sth_bytes_sent"] + final_mesh["sth_bytes_recv"],
            "avg_quic_delta_wire_bytes_per_round": int(
                (final_mesh["delta_bytes_sent"] + final_mesh["delta_bytes_recv"]) / max(1, rounds)
            ),
            "envelopes_deduped": final_mesh["envelopes_deduped"],
            "wall_clock_sec": round(wall_clock_sec, 3),
            "effective_tokens_per_sec": round(cumulative_tokens / max(wall_clock_sec - total_eval_sec, 1e-3), 2),
            "wall_clock_breakdown_sec": {
                "compute_sec": round(total_compute_sec, 4),
                "zero_offload_sec": round(total_zero_offload_sec, 4),
                "compression_sec": round(total_compression_sec, 4),
                "quic_gossip_sec": round(total_quic_gossip_sec, 4),
                "outer_merge_sec": round(total_outer_merge_sec, 4),
                "validation_eval_sec": round(total_eval_sec, 4),
            },
            "per_round": round_history,
        }
    finally:
        for c in coord_clients:
            try:
                c.close()
            except Exception:
                pass
        for m in mesh_clients:
            try:
                m.close()
            except Exception:
                pass
        for p in mesh_procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                p.kill()
        if raft_proc is not None:
            try:
                raft_proc.terminate()
                raft_proc.wait(timeout=5)
            except Exception:
                raft_proc.kill()
        gc.collect()
        if gpu_device.type == "cuda":
            torch.cuda.empty_cache()


def _run_centralized_baseline(
    cfg: MoEConfig,
    init_weights: dict[str, torch.Tensor],
    dataset: MicroShardDataset,
    val_batches: list[tuple[torch.Tensor, torch.Tensor]],
    token_milestones: list[tuple[int, int]],
    tokens_per_step: int,
    lr: float,
    gpu_device: torch.device,
) -> dict:
    """Single-GPU centralized standard AdamW baseline on the EXACT SAME token budget."""
    gc.collect()
    if gpu_device.type == "cuda":
        torch.cuda.empty_cache()
        torch.cuda.reset_peak_memory_stats(gpu_device)

    model = FineGrainedMoEModel(cfg).to(device=gpu_device, dtype=torch.float32)
    with torch.no_grad():
        for name, param in model.named_parameters():
            param.copy_(init_weights[name].to(device=gpu_device, dtype=torch.float32))

    # Standard AdamW (decoupled weight decay on 2D+ matrices, matching StagedZeROOffloadAdamW).
    decay_params = [p for p in model.parameters() if p.requires_grad and p.ndim >= 2]
    no_decay_params = [p for p in model.parameters() if p.requires_grad and p.ndim < 2]
    optimizer = torch.optim.AdamW(
        [
            {"params": decay_params, "weight_decay": 0.01},
            {"params": no_decay_params, "weight_decay": 0.0},
        ],
        lr=lr,
        betas=(0.9, 0.95),
        eps=1e-8,
    )

    init_eval = _evaluate_validation(model, val_batches, gpu_device, use_amp=True)
    print(
        f"[centralized]   round=00 tokens=0 "
        f"val_ce={init_eval['val_ce_loss']:.4f} val_ppl={init_eval['val_perplexity']:.2f} "
        f"router_entropy={init_eval['router_entropy']:.4f}",
        flush=True,
    )

    history: list[dict] = []
    tokens_seen = 0
    steps = 0
    total_compute_sec = 0.0
    total_opt_sec = 0.0
    total_eval_sec = 0.0
    t_start = time.monotonic()

    model.train()
    batch_size = max(1, tokens_per_step // cfg.max_seq_len)
    train_loader = dataset.make_batch_loader(batch_size=batch_size, seq_len=cfg.max_seq_len)
    for round_id, target_tokens in token_milestones:
        while tokens_seen < target_tokens:
            x, y = train_loader(tokens_seen, tokens_per_step)
            x = x.to(gpu_device, non_blocking=True)
            y = y.to(gpu_device, non_blocking=True)

            t_c = time.monotonic()
            optimizer.zero_grad(set_to_none=True)
            with torch.amp.autocast(device_type="cuda", dtype=torch.bfloat16):
                _, loss, _ = model(x, targets=y)
            assert loss is not None
            loss.backward()
            torch.cuda.synchronize(gpu_device)
            total_compute_sec += time.monotonic() - t_c

            t_o = time.monotonic()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            torch.cuda.synchronize(gpu_device)
            total_opt_sec += time.monotonic() - t_o

            steps += 1
            tokens_seen += tokens_per_step

        t_e = time.monotonic()
        ev = _evaluate_validation(model, val_batches, gpu_device, use_amp=True)
        total_eval_sec += time.monotonic() - t_e

        peak_alloc_mb = torch.cuda.max_memory_allocated(gpu_device) / (1024.0 * 1024.0)
        peak_res_mb = torch.cuda.max_memory_reserved(gpu_device) / (1024.0 * 1024.0)
        history.append(
            {
                "milestone_round_id": round_id,
                "steps": steps,
                "cumulative_tokens": tokens_seen,
                "val_ce_loss": ev["val_ce_loss"],
                "val_perplexity": ev["val_perplexity"],
                "val_aux_loss": ev["val_aux_loss"],
                "router_entropy_val": ev["router_entropy"],
                "min_expert_frac": ev["min_expert_frac"],
                "max_expert_frac": ev["max_expert_frac"],
                "peak_vram_allocated_mb": round(peak_alloc_mb, 2),
                "peak_vram_reserved_mb": round(peak_res_mb, 2),
            }
        )
        print(
            f"[centralized]   round={round_id:02d}/{len(token_milestones)} cum_tok={tokens_seen:7d} "
            f"steps={steps:4d} val_ce={ev['val_ce_loss']:.4f} val_ppl={ev['val_perplexity']:7.2f} "
            f"H_router={ev['router_entropy']:.4f} vram_res={peak_res_mb:.0f}MB",
            flush=True,
        )

    wall_clock_sec = time.monotonic() - t_start
    peak_alloc_mb = torch.cuda.max_memory_allocated(gpu_device) / (1024.0 * 1024.0)
    peak_res_mb = torch.cuda.max_memory_reserved(gpu_device) / (1024.0 * 1024.0)
    _, self_hwm_mb = _read_proc_mem_mb(os.getpid())

    return {
        "optimizer": "torch.optim.AdamW (FP32 GPU states + BF16 autocast)",
        "initial_eval": init_eval,
        "total_steps": steps,
        "total_tokens": tokens_seen,
        "final_val_ce_loss": history[-1]["val_ce_loss"],
        "final_val_perplexity": history[-1]["val_perplexity"],
        "mean_router_entropy": round(
            sum(h["router_entropy_val"] for h in history) / len(history), 5
        ),
        "peak_vram_allocated_mb": round(peak_alloc_mb, 2),
        "peak_vram_reserved_mb": round(peak_res_mb, 2),
        "peak_host_ram_mb": round(self_hwm_mb, 2),
        "wall_clock_sec": round(wall_clock_sec, 3),
        "effective_tokens_per_sec": round(tokens_seen / max(wall_clock_sec - total_eval_sec, 1e-3), 2),
        "wall_clock_breakdown_sec": {
            "compute_sec": round(total_compute_sec, 4),
            "optimizer_step_sec": round(total_opt_sec, 4),
            "validation_eval_sec": round(total_eval_sec, 4),
        },
        "per_milestone": history,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="RTX 3060 TinyStories MoE Real-Hardware Benchmark")
    parser.add_argument("--data-dir", type=pathlib.Path, default=ROOT / "bench" / "data")
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=ROOT / "bench" / "results" / "rtx3060_benchmark_report.json",
    )
    parser.add_argument("--target-tokens", type=int, default=5_000_000)
    parser.add_argument("--rounds", type=int, default=16)
    parser.add_argument("--round-duration-sec", type=float, default=5.0)
    parser.add_argument("--tokens-per-shard", type=int, default=1024)
    parser.add_argument("--inner-lr", type=float, default=8e-4)
    parser.add_argument("--outer-lr", type=float, default=0.7)
    parser.add_argument("--outer-momentum", type=float, default=0.7)
    parser.add_argument("--topk-ratio", type=float, default=0.05)
    parser.add_argument("--max-outer-delta-norm", type=float, default=5.0)
    parser.add_argument("--val-batches", type=int, default=16)
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()

    if not torch.cuda.is_available():
        raise SystemExit("CUDA GPU is required for bench/run_real_benchmark.py (RTX 3060 not detected)")

    gpu_device = torch.device("cuda:0")
    gpu_props = torch.cuda.get_device_properties(gpu_device)
    gpu_name = gpu_props.name
    gpu_total_vram_mb = round(gpu_props.total_memory / (1024.0 * 1024.0), 2)

    print(
        f"==> Hardware: {gpu_name} ({gpu_total_vram_mb:.0f} MB VRAM) | "
        f"PyTorch {torch.__version__} | BF16={torch.cuda.is_bf16_supported()}",
        flush=True,
    )

    # 1. Ensure TinyStories BPE-4096 micro-shards exist on disk.
    dataset = build_or_load_tinystories_shards(
        data_dir=args.data_dir,
        vocab_size=4096,
        target_tokens=args.target_tokens,
        allow_download=False,
    )
    batch_size = max(1, args.tokens_per_shard // 512)
    val_batches = dataset.get_val_batches(
        num_batches=args.val_batches, batch_size=batch_size, seq_len=512
    )

    # 2. Build deterministic initial weights for `MoEConfig.rtx3060_50m()`.
    cfg = MoEConfig.rtx3060_50m()
    torch.manual_seed(args.seed)
    torch.cuda.manual_seed_all(args.seed)
    init_model = FineGrainedMoEModel(cfg)
    total_params = init_model.num_parameters()
    init_weights = {
        k: v.detach().to(device="cpu", dtype=torch.float32).clone()
        for k, v in init_model.named_parameters()
    }
    del init_model
    gc.collect()

    print(
        f"==> Model: MoEConfig.rtx3060_50m() | params={total_params:,} | "
        f"layers={cfg.n_layers} experts={cfg.num_experts} top_k={cfg.top_k} "
        f"d_model={cfg.d_model} seq_len={cfg.max_seq_len} vocab={cfg.vocab_size}",
        flush=True,
    )
    print(
        f"==> Dataset: source={dataset.source} | "
        f"train_tokens={len(dataset.train_tokens):,} val_tokens={len(dataset.val_tokens):,} | "
        f"eval_tokens={args.val_batches * args.tokens_per_shard:,}",
        flush=True,
    )

    # 3. Experiment (b): Hybrid Decentralized Cluster (1 RTX 3060 + 2 CPU workers over live Raft & Iroh QUIC).
    print("\n=== Experiment (b): Hybrid Decentralized Cluster (RTX 3060 + 2 CPU over Iroh QUIC & Raft) ===", flush=True)
    decentralized = _run_decentralized_experiment(
        cfg=cfg,
        init_weights=init_weights,
        dataset=dataset,
        val_batches=val_batches,
        rounds=args.rounds,
        round_duration_sec=args.round_duration_sec,
        tokens_per_shard=args.tokens_per_shard,
        inner_lr=args.inner_lr,
        outer_lr=args.outer_lr,
        outer_momentum=args.outer_momentum,
        topk_ratio=args.topk_ratio,
        max_outer_delta_norm=args.max_outer_delta_norm,
        gpu_device=gpu_device,
    )

    # 4. Experiment (a): Centralized Single-GPU Baseline on the EXACT SAME cumulative token milestones!
    token_milestones = [
        (int(r["round_id"]), int(r["cumulative_tokens"])) for r in decentralized["per_round"]
    ]
    print(
        f"\n=== Experiment (a): Single-GPU Centralized Baseline (exact same {decentralized['total_tokens']:,} tokens) ===",
        flush=True,
    )
    centralized = _run_centralized_baseline(
        cfg=cfg,
        init_weights=init_weights,
        dataset=dataset,
        val_batches=val_batches,
        token_milestones=token_milestones,
        tokens_per_step=args.tokens_per_shard,
        lr=args.inner_lr,
        gpu_device=gpu_device,
    )

    # 5. Assemble & validate final benchmark report.
    assert decentralized["peak_vram_reserved_mb"] < 5000.0, (
        f"Decentralized peak VRAM exceeded 5.0 GB budget: {decentralized['peak_vram_reserved_mb']} MB"
    )
    assert centralized["peak_vram_reserved_mb"] < 5000.0, (
        f"Centralized peak VRAM exceeded 5.0 GB budget: {centralized['peak_vram_reserved_mb']} MB"
    )
    assert decentralized["final_val_perplexity"] < decentralized["initial_eval"]["val_perplexity"] * 0.25, (
        f"Decentralized perplexity did not converge sufficiently: {decentralized['initial_eval']['val_perplexity']} -> {decentralized['final_val_perplexity']}"
    )
    assert centralized["final_val_perplexity"] < centralized["initial_eval"]["val_perplexity"] * 0.25, (
        f"Centralized perplexity did not converge sufficiently: {centralized['initial_eval']['val_perplexity']} -> {centralized['final_val_perplexity']}"
    )

    dense_fp32_bytes = total_params * 4
    avg_env_bytes = int(
        sum(r["avg_envelope_bytes"] for r in decentralized["per_round"]) / max(1, args.rounds)
    )
    report = {
        "benchmark": "rtx3060_tinystories_moe_50m",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hardware": {
            "gpu_name": gpu_name,
            "gpu_total_vram_mb": gpu_total_vram_mb,
            "bf16_supported": bool(torch.cuda.is_bf16_supported()),
            "torch_version": torch.__version__,
            "cpu_count": os.cpu_count(),
        },
        "model": {
            "preset": "MoEConfig.rtx3060_50m",
            "total_parameters": total_params,
            "vocab_size": cfg.vocab_size,
            "d_model": cfg.d_model,
            "n_heads": cfg.n_heads,
            "n_layers": cfg.n_layers,
            "num_experts": cfg.num_experts,
            "top_k": cfg.top_k,
            "expert_hidden_dim": cfg.expert_hidden_dim,
            "max_seq_len": cfg.max_seq_len,
            "aux_loss_coef": cfg.aux_loss_coef,
        },
        "dataset": {
            "source": dataset.source,
            "dataset_sha256": dataset.dataset_sha256,
            "vocab_size": dataset.vocab_size,
            "train_tokens": len(dataset.train_tokens),
            "val_tokens": len(dataset.val_tokens),
            "seq_len": cfg.max_seq_len,
            "tokens_per_shard": args.tokens_per_shard,
            "eval_tokens": args.val_batches * args.tokens_per_shard,
        },
        "hyperparameters": {
            "rounds": args.rounds,
            "round_duration_sec": args.round_duration_sec,
            "inner_lr": args.inner_lr,
            "outer_lr": args.outer_lr,
            "outer_momentum": args.outer_momentum,
            "sparseloco_topk_ratio": args.topk_ratio,
            "max_outer_delta_norm": args.max_outer_delta_norm,
            "seed": args.seed,
        },
        "comparison_summary": {
            "matched_token_budget": decentralized["total_tokens"],
            "centralized_total_tokens": centralized["total_tokens"],
            "initial_val_perplexity": centralized["initial_eval"]["val_perplexity"],
            "centralized_final_val_perplexity": centralized["final_val_perplexity"],
            "decentralized_final_val_perplexity": decentralized["final_val_perplexity"],
            "centralized_peak_vram_reserved_mb": centralized["peak_vram_reserved_mb"],
            "decentralized_peak_vram_reserved_mb": decentralized["peak_vram_reserved_mb"],
            "vram_under_5gb_budget": (
                decentralized["peak_vram_reserved_mb"] < 5000.0
                and centralized["peak_vram_reserved_mb"] < 5000.0
            ),
            "decentralized_mean_router_entropy": decentralized["mean_router_entropy"],
            "centralized_mean_router_entropy": centralized["mean_router_entropy"],
            "dense_fp32_checkpoint_bytes": dense_fp32_bytes,
            "avg_sparseloco_envelope_bytes": avg_env_bytes,
            "sparseloco_compression_ratio_vs_fp32": round(
                dense_fp32_bytes / max(1, avg_env_bytes), 2
            ),
            "avg_quic_delta_wire_bytes_per_round": decentralized[
                "avg_quic_delta_wire_bytes_per_round"
            ],
        },
        "centralized_baseline": centralized,
        "decentralized_cluster": decentralized,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\n==> Wrote real-hardware benchmark report to {args.output}", flush=True)
    print(json.dumps(report["comparison_summary"], indent=2), flush=True)


if __name__ == "__main__":
    main()
