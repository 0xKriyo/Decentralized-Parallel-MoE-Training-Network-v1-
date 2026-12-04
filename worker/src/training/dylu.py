"""Time-boxed DyLU inner training loop with pull-based fenced micro-shard leases,
isolated staged gradient commit buffer, 50-step sparse commitments, and SparseLoCo
envelope emission.
"""

from __future__ import annotations

import hashlib
import json
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Protocol

import torch

from crypto import (
    DOMAIN_COMMIT_ACK,
    KeyPair,
    canonical_commit_ack_payload,
    verify_domain,
)
from model.moe import FineGrainedMoEModel
from model.sharding import compute_step_commitment
from proto import control_pb2, dataplane_pb2, transparency_pb2
from training.sparseloco import SparseLoCoCompressor, sign_envelope
from training.zero_offload import StagedZeROOffloadAdamW


class LeaseBrokerClient(Protocol):
    """Abstract coordinator lease broker interface (implemented by gRPC client or local coordinator)."""

    def request_lease(
        self, round_id: int, peer_id: str, expert_group_id: int
    ) -> control_pb2.LeaseGrant: ...

    def commit_lease(
        self, req: control_pb2.CommitRequest
    ) -> control_pb2.CommitAck: ...


class LocalFencedLeaseBroker:
    """Thread-safe local replica of the Go coordinator's monotonic-fencing micro-shard broker.

    Enforces identical invariants to `control-plane/internal/leases`:
    - Strictly monotonic `fencing_token` per `shard_id`
    - TTL expiration re-lease increments `fencing_token`
    - `COMMIT` with stale token or expired TTL returns `COMMIT_STATUS_REJECT_STALE`
    - Valid `COMMIT` returns a coordinator Ed25519-signed `CommitAck`
    """

    def __init__(
        self,
        coordinator_key: KeyPair,
        lease_ttl_sec: float = 3.0,
        tokens_per_shard: int = 256,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._coord_key = coordinator_key
        self._ttl_sec = lease_ttl_sec
        self._tokens_per_shard = tokens_per_shard
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._shards: dict[int, dict[str, dict[str, object]]] = {}
        self._order: dict[int, list[str]] = {}

    @property
    def coordinator_pub_key(self) -> bytes:
        return self._coord_key.public_key()

    def enqueue_round(self, round_id: int, num_shards: int, base_offset: int = 0) -> None:
        with self._lock:
            rmap = self._shards.setdefault(round_id, {})
            rorder = self._order.setdefault(round_id, [])
            for i in range(num_shards):
                offset = base_offset + i * self._tokens_per_shard
                digest = hashlib.sha256(
                    b"dmoe-microshard-v1:"
                    + struct.pack(">QQI", round_id, offset, self._tokens_per_shard)
                ).hexdigest()[:32]
                shard_id = f"shard:{digest}"
                if shard_id not in rmap:
                    rmap[shard_id] = {
                        "shard_id": shard_id,
                        "offset": offset,
                        "tokens": self._tokens_per_shard,
                        "fencing_token": 0,
                        "status": "queued",
                        "holder": "",
                        "expires_at": 0.0,
                    }
                    rorder.append(shard_id)

    def request_lease(
        self, round_id: int, peer_id: str, expert_group_id: int = 0
    ) -> control_pb2.LeaseGrant:
        del expert_group_id
        with self._lock:
            now = self._clock()
            rmap = self._shards.get(round_id, {})
            rorder = self._order.get(round_id, [])
            chosen: dict[str, object] | None = None

            # Priority 1: Reclaim any expired uncommitted lease (monotonic token increment)
            for sid in rorder:
                s = rmap[sid]
                if s["status"] == "leased" and now >= float(s["expires_at"]):
                    chosen = s
                    break
            # Priority 2: Next queued shard
            if chosen is None:
                for sid in rorder:
                    s = rmap[sid]
                    if s["status"] == "queued":
                        chosen = s
                        break

            if chosen is None:
                return control_pb2.LeaseGrant(granted=False, round_id=round_id)

            chosen["fencing_token"] = int(chosen["fencing_token"]) + 1
            chosen["status"] = "leased"
            chosen["holder"] = peer_id
            chosen["expires_at"] = now + self._ttl_sec
            return control_pb2.LeaseGrant(
                granted=True,
                round_id=round_id,
                shard_id=str(chosen["shard_id"]),
                fencing_token=int(chosen["fencing_token"]),
                dataset_offset=int(chosen["offset"]),
                token_count=int(chosen["tokens"]),
                issued_unix_ms=int(now * 1000),
                expires_unix_ms=int((now + self._ttl_sec) * 1000),
            )

    def commit_lease(self, req: control_pb2.CommitRequest) -> control_pb2.CommitAck:
        with self._lock:
            now = self._clock()
            s = self._shards.get(req.round_id, {}).get(req.shard_id)
            if s is None:
                return control_pb2.CommitAck(
                    status=control_pb2.COMMIT_STATUS_REJECT_INVALID,
                    round_id=req.round_id,
                    peer_id=req.peer_id,
                    shard_id=req.shard_id,
                    fencing_token=req.fencing_token,
                )

            highest = int(s["fencing_token"])
            if (
                s["status"] != "leased"
                or req.fencing_token != highest
                or req.peer_id != str(s["holder"])
                or now > float(s["expires_at"])
            ):
                return control_pb2.CommitAck(
                    status=control_pb2.COMMIT_STATUS_REJECT_STALE,
                    round_id=req.round_id,
                    peer_id=req.peer_id,
                    shard_id=req.shard_id,
                    fencing_token=req.fencing_token,
                    current_highest_token=highest,
                )

            shard_tokens = int(s["tokens"])
            if req.tokens_processed != 0 and int(req.tokens_processed) != shard_tokens:
                return control_pb2.CommitAck(
                    status=control_pb2.COMMIT_STATUS_REJECT_INVALID,
                    round_id=req.round_id,
                    peer_id=req.peer_id,
                    shard_id=req.shard_id,
                    fencing_token=req.fencing_token,
                    current_highest_token=highest,
                )
            tokens = shard_tokens
            s["status"] = "committed"
            ack_payload = canonical_commit_ack_payload(
                round_id=req.round_id,
                peer_id=req.peer_id,
                shard_id=req.shard_id,
                fencing_token=req.fencing_token,
                tokens_processed=tokens,
            )
            sig = self._coord_key.sign_domain(DOMAIN_COMMIT_ACK, ack_payload)
            return control_pb2.CommitAck(
                status=control_pb2.COMMIT_STATUS_ACCEPTED,
                round_id=req.round_id,
                peer_id=req.peer_id,
                shard_id=req.shard_id,
                fencing_token=req.fencing_token,
                tokens_processed=tokens,
                current_highest_token=highest,
                coordinator_sig=sig,
            )


@dataclass
class DyLURoundConfig:
    round_id: int
    expert_group_id: int = 0
    round_duration_sec: float = 20.0
    grace_sec: float = 5.0
    step_commitment_interval: int = 50
    base_checkpoint_blake3: str = "blake3:init"
    simulated_step_delay_sec: float = 0.0
    use_amp: bool = False
    amp_dtype: torch.dtype = torch.bfloat16


@dataclass
class DyLURoundStats:
    peer_id: str
    round_id: int
    inner_steps: int
    total_tokens_processed: int
    stale_rejections: int
    mean_loss: float
    commitments_emitted: int
    envelope: dataplane_pb2.SparseLoCoEnvelope
    mean_router_entropy: float = 0.0
    mean_aux_loss: float = 0.0
    compute_sec: float = 0.0
    offload_sec: float = 0.0
    compress_sec: float = 0.0


BatchLoader = Callable[[int, int], tuple[torch.Tensor, torch.Tensor]]


class DyLUWorker:
    """Executes time-boxed DyLU outer rounds with staged commits and SparseLoCo emission."""

    def __init__(
        self,
        keypair: KeyPair,
        model: FineGrainedMoEModel,
        optimizer: StagedZeROOffloadAdamW,
        compressor: SparseLoCoCompressor,
        lease_client: LeaseBrokerClient,
        coordinator_pub_key: bytes,
        batch_loader: BatchLoader,
        device: torch.device | str = "cpu",
    ) -> None:
        self.keypair = keypair
        self.model = model
        self.optimizer = optimizer
        self.compressor = compressor
        self.lease_client = lease_client
        self.coordinator_pub_key = coordinator_pub_key
        self.batch_loader = batch_loader
        self.device = torch.device(device)

    def run_round(
        self,
        cfg: DyLURoundConfig,
        latest_sth: transparency_pb2.SignedTreeHead | None = None,
        before_commit_hook: Callable[[int, control_pb2.LeaseGrant], None] | None = None,
        stop_event: threading.Event | None = None,
    ) -> DyLURoundStats:
        """Run one wall-clock-bounded DyLU round and return the signed SparseLoCoEnvelope."""
        self.model.train()
        theta_0 = self.optimizer.snapshot_master_weights_cpu()

        compute_deadline = time.monotonic() + cfg.round_duration_sec
        grace_deadline = compute_deadline + cfg.grace_sec

        acked_manifest: list[dataplane_pb2.AckedShardManifestEntry] = []
        step_commitments: list[dataplane_pb2.SparseStepCommitment] = []
        inner_steps = 0
        total_tokens = 0
        stale_rejections = 0
        losses: list[float] = []
        router_entropies: list[float] = []
        aux_losses: list[float] = []
        compute_sec = 0.0
        offload_sec = 0.0

        while time.monotonic() < compute_deadline:
            if stop_event is not None and stop_event.is_set():
                break
            grant = self.lease_client.request_lease(
                round_id=cfg.round_id,
                peer_id=self.keypair.peer_id(),
                expert_group_id=cfg.expert_group_id,
            )
            if not grant.granted:
                # No shards left right now; wait briefly or exit at deadline.
                if time.monotonic() >= compute_deadline:
                    break
                time.sleep(0.01)
                continue

            # 1. Load deterministic token batch for the leased micro-shard.
            input_ids, targets = self.batch_loader(grant.dataset_offset, grant.token_count)
            input_ids = input_ids.to(self.device, non_blocking=(self.device.type == "cuda"))
            targets = targets.to(self.device, non_blocking=(self.device.type == "cuda"))

            # 2. Forward & backward in native device precision -> stage gradients WITHOUT stepping AdamW!
            t_comp = time.monotonic()
            self.model.zero_grad(set_to_none=True)
            if cfg.use_amp and self.device.type == "cuda":
                with torch.amp.autocast(device_type="cuda", dtype=cfg.amp_dtype):
                    _, loss, aux_loss = self.model(input_ids, targets=targets)
            else:
                _, loss, aux_loss = self.model(input_ids, targets=targets)
            assert loss is not None
            if not torch.isfinite(loss).all():
                compute_sec += time.monotonic() - t_comp
                self.optimizer.discard_staged()
                stale_rejections += 1
                continue
            loss.backward()
            if self.device.type == "cuda":
                torch.cuda.synchronize(self.device)
            compute_sec += time.monotonic() - t_comp

            t_off = time.monotonic()
            self.optimizer.stage_gradients_from_model()
            offload_sec += time.monotonic() - t_off

            r_stats = self.model.router_utilization_stats()
            step_entropy = float(r_stats["mean_entropy"])
            step_aux = float(aux_loss.detach().item())

            if cfg.simulated_step_delay_sec > 0:
                time.sleep(cfg.simulated_step_delay_sec)

            if before_commit_hook is not None:
                before_commit_hook(inner_steps, grant)

            # Respect bounded grace barrier before attempting commit.
            if time.monotonic() > grace_deadline:
                self.optimizer.discard_staged()
                break

            # 3. Request fenced CommitAck from coordinator BEFORE mutating AdamW state!
            commit_req = control_pb2.CommitRequest(
                round_id=cfg.round_id,
                peer_id=self.keypair.peer_id(),
                shard_id=grant.shard_id,
                fencing_token=grant.fencing_token,
                tokens_processed=grant.token_count,
                timestamp_unix_ms=int(time.time() * 1000),
            )
            ack = self.lease_client.commit_lease(commit_req)

            if ack.status == control_pb2.COMMIT_STATUS_ACCEPTED:
                if ack.round_id != cfg.round_id or int(ack.tokens_processed) != int(grant.token_count):
                    self.optimizer.discard_staged()
                    raise RuntimeError("coordinator CommitAck round/token_count mismatch")
                # Verify coordinator Ed25519 signature before committing local optimizer state!
                ack_payload = canonical_commit_ack_payload(
                    round_id=cfg.round_id,
                    peer_id=self.keypair.peer_id(),
                    shard_id=grant.shard_id,
                    fencing_token=grant.fencing_token,
                    tokens_processed=ack.tokens_processed,
                )
                if not verify_domain(
                    self.coordinator_pub_key,
                    DOMAIN_COMMIT_ACK,
                    ack_payload,
                    ack.coordinator_sig,
                ):
                    self.optimizer.discard_staged()
                    raise RuntimeError("coordinator CommitAck Ed25519 signature invalid")

                t_commit = time.monotonic()
                self.optimizer.commit_staged_step()
                if self.device.type == "cuda":
                    torch.cuda.synchronize(self.device)
                offload_sec += time.monotonic() - t_commit

                inner_steps += 1
                total_tokens += int(ack.tokens_processed)
                losses.append(float(loss.item()))
                router_entropies.append(step_entropy)
                aux_losses.append(step_aux)

                acked_manifest.append(
                    dataplane_pb2.AckedShardManifestEntry(
                        shard_id=grant.shard_id,
                        fencing_token=grant.fencing_token,
                        tokens_processed=ack.tokens_processed,
                        coordinator_sig=ack.coordinator_sig,
                    )
                )

                # Emit sparse step commitment every 50 inner steps (or configurable interval).
                if (
                    cfg.step_commitment_interval > 0
                    and inner_steps % cfg.step_commitment_interval == 0
                ):
                    step_commitments.append(
                        compute_step_commitment(
                            step_index=inner_steps,
                            params=self.optimizer.master_params,
                        )
                    )
            else:
                # REJECT_STALE (or invalid): immediately discard staging buffer, zero AdamW mutation!
                self.optimizer.discard_staged()
                stale_rejections += 1
                print(
                    f"[worker {self.keypair.peer_id()[:10]}] REJECT_STALE round={cfg.round_id} "
                    f"shard={grant.shard_id} token={grant.fencing_token} "
                    f"highest={int(ack.current_highest_token)} "
                    f"DMOE_EVENT {json.dumps({'type': 'reject_stale', 'round_id': int(cfg.round_id), 'peer_id': self.keypair.peer_id(), 'shard_id': grant.shard_id, 'fencing_token': int(grant.fencing_token), 'highest_token': int(ack.current_highest_token)}, sort_keys=True)}",
                    flush=True,
                )

        # 4. At outer barrier: compute Δθ_i = θ^(0) - θ_i^(H_i) and compress via SparseLoCo,
        # keying error-feedback buffers strictly by (expert_group_id, param_name).
        t_cmp = time.monotonic()
        theta_h = self.optimizer.snapshot_master_weights_cpu()
        chunks = self.compressor.compress_pseudo_gradients(
            theta_0,
            theta_h,
            expert_group_id=cfg.expert_group_id,
        )
        compress_sec = time.monotonic() - t_cmp

        env = dataplane_pb2.SparseLoCoEnvelope(
            round_id=cfg.round_id,
            expert_group_id=cfg.expert_group_id,
            sender_peer_id=self.keypair.peer_id(),
            sender_pub_key=self.keypair.public_key(),
            total_tokens_processed=total_tokens,
            inner_steps=inner_steps,
            compressed_deltas=chunks,
            acked_manifest=acked_manifest,
            sparse_step_hashes=step_commitments,
            base_checkpoint_blake3=cfg.base_checkpoint_blake3,
            created_unix_ms=int(time.time() * 1000),
        )
        if latest_sth is not None:
            env.latest_sth.CopyFrom(latest_sth)
        sign_envelope(self.keypair, env)

        mean_loss = sum(losses) / len(losses) if losses else float("nan")
        mean_router_entropy = (
            sum(router_entropies) / len(router_entropies) if router_entropies else 0.0
        )
        mean_aux_loss = sum(aux_losses) / len(aux_losses) if aux_losses else 0.0
        return DyLURoundStats(
            peer_id=self.keypair.peer_id(),
            round_id=cfg.round_id,
            inner_steps=inner_steps,
            total_tokens_processed=total_tokens,
            stale_rejections=stale_rejections,
            mean_loss=mean_loss,
            commitments_emitted=len(step_commitments),
            envelope=env,
            mean_router_entropy=mean_router_entropy,
            mean_aux_loss=mean_aux_loss,
            compute_sec=compute_sec,
            offload_sec=offload_sec,
            compress_sec=compress_sec,
        )
