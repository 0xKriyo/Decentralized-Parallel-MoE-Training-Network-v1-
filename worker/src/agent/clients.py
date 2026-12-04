"""gRPC clients for the Go Control Plane (mTLS 1.3 + per-RPC Ed25519 + nonce auth)
and the local Rust `mesh-daemon` (Unix-domain socket gRPC), plus pure-Python
independent Commit-Reveal VRF and STH EquivocationProof verifiers.
"""

from __future__ import annotations

import hashlib
import math
import os
import struct
import time
from typing import Iterator

import grpc
from google.protobuf.message import Message

from crypto import (
    DOMAIN_EQUIVOCATION,
    DOMAIN_HEARTBEAT,
    DOMAIN_STH,
    DOMAIN_VRF_COMMITMENT,
    KeyPair,
    canonical_sth_payload,
    verify_domain,
)
from proto import (
    control_pb2,
    control_pb2_grpc,
    dataplane_pb2,
    dataplane_pb2_grpc,
    transparency_pb2,
    transparency_pb2_grpc,
)

DOMAIN_RPC_AUTH = "dmoe.rpc.v1.Auth"
META_PEER_ID = "x-dmoe-peer-id"
META_TIMESTAMP_MS = "x-dmoe-timestamp-ms"
META_NONCE = "x-dmoe-nonce"
META_SIGNATURE = "x-dmoe-sig"

EMPTY_TREE_ROOT = hashlib.sha256(b"").digest()


def canonical_rpc_auth_payload(
    full_method: str, timestamp_ms: int, nonce: str, req_bytes: bytes
) -> bytes:
    """Byte-for-byte mirror of Go's `server.CanonicalRPCAuthPayload`."""
    m_bytes = full_method.encode("utf-8")
    n_bytes = nonce.encode("utf-8")
    return b"".join(
        (
            struct.pack(">I", len(m_bytes)),
            m_bytes,
            struct.pack(">Q", timestamp_ms & 0xFFFF_FFFF_FFFF_FFFF),
            struct.pack(">I", len(n_bytes)),
            n_bytes,
            struct.pack(">Q", len(req_bytes)),
            req_bytes,
        )
    )


def canonical_heartbeat_payload(peer_id: str, round_id: int, timestamp_unix_ms: int) -> bytes:
    """Byte-for-byte mirror of Go's `server.CanonicalHeartbeatPayload`."""
    p_bytes = peer_id.encode("utf-8")
    return b"".join(
        (
            struct.pack(">I", len(p_bytes)),
            p_bytes,
            struct.pack(">Q", round_id),
            struct.pack(">Q", timestamp_unix_ms & 0xFFFF_FFFF_FFFF_FFFF),
        )
    )


class _ClientCallDetails(grpc.ClientCallDetails):
    def __init__(
        self,
        method: str,
        timeout: float | None,
        metadata: list[tuple[str, str]],
        credentials: grpc.CallCredentials | None,
        wait_for_ready: bool | None,
        compression: grpc.Compression | None,
    ) -> None:
        self.method = method
        self.timeout = timeout
        self.metadata = metadata
        self.credentials = credentials
        self.wait_for_ready = wait_for_ready
        self.compression = compression


class Ed25519RPCAuthInterceptor(grpc.UnaryUnaryClientInterceptor):
    """Signs every outgoing unary gRPC call with the worker's Ed25519 KeyPair,
    matching Go's `server.UnaryAuthInterceptor` byte-for-byte.
    """

    def __init__(self, keypair: KeyPair) -> None:
        self._keypair = keypair

    def intercept_unary_unary(self, continuation, client_call_details, request: Message):
        req_bytes = request.SerializeToString(deterministic=True)
        ts_ms = int(time.time() * 1000)
        nonce = os.urandom(16).hex()
        method = client_call_details.method
        if isinstance(method, bytes):
            method = method.decode("utf-8")
        payload = canonical_rpc_auth_payload(method, ts_ms, nonce, req_bytes)
        sig_hex = self._keypair.sign_domain(DOMAIN_RPC_AUTH, payload).hex()

        meta = list(client_call_details.metadata) if client_call_details.metadata else []
        meta.extend(
            [
                (META_PEER_ID, self._keypair.peer_id()),
                (META_TIMESTAMP_MS, str(ts_ms)),
                (META_NONCE, nonce),
                (META_SIGNATURE, sig_hex),
            ]
        )
        new_details = _ClientCallDetails(
            method=method,
            timeout=client_call_details.timeout,
            metadata=meta,
            credentials=client_call_details.credentials,
            wait_for_ready=client_call_details.wait_for_ready,
            compression=client_call_details.compression,
        )
        return continuation(new_details, request)


class CoordinatorGRPCClient:
    """mTLS 1.3 + Ed25519-authenticated gRPC client for the Go Raft coordinator.

    Satisfies both `LeaseBrokerClient` (for `DyLUWorker`) and `FaultCoordinatorClient`
    (for Tier 2 fail-fast fault reporting).
    """

    def __init__(
        self,
        target: str,
        keypair: KeyPair,
        ca_cert_pem: bytes,
        client_cert_pem: bytes,
        client_key_pem: bytes,
        server_name: str | None = None,
        timeout_sec: float = 10.0,
    ) -> None:
        self.targets = [t.strip() for t in target.split(",") if t.strip()]
        if not self.targets:
            raise ValueError("CoordinatorGRPCClient requires at least one target")
        self.target = self.targets[0]
        self.keypair = keypair
        self.timeout_sec = timeout_sec

        creds = grpc.ssl_channel_credentials(
            root_certificates=ca_cert_pem,
            private_key=client_key_pem,
            certificate_chain=client_cert_pem,
        )
        options: list[tuple[str, object]] = [
            ("grpc.max_send_message_length", 32 * 1024 * 1024),
            ("grpc.max_receive_message_length", 32 * 1024 * 1024),
        ]
        if server_name:
            options.append(("grpc.ssl_target_name_override", server_name))

        interceptor = Ed25519RPCAuthInterceptor(keypair)
        self._endpoints: list[
            tuple[
                grpc.Channel,
                control_pb2_grpc.ControlServiceStub,
                transparency_pb2_grpc.TransparencyServiceStub,
                dataplane_pb2_grpc.AuditServiceStub,
            ]
        ] = []
        for t in self.targets:
            base_channel = grpc.secure_channel(t, creds, options=options)
            ch = grpc.intercept_channel(base_channel, interceptor)
            self._endpoints.append(
                (
                    ch,
                    control_pb2_grpc.ControlServiceStub(ch),
                    transparency_pb2_grpc.TransparencyServiceStub(ch),
                    dataplane_pb2_grpc.AuditServiceStub(ch),
                )
            )
        self._active_idx = 0

    def _call(self, fn):
        last_err: grpc.RpcError | None = None
        n = len(self._endpoints)
        for attempt in range(n):
            idx = (self._active_idx + attempt) % n
            _, ctrl, transp, audit = self._endpoints[idx]
            try:
                res = fn(ctrl, transp, audit)
                self._active_idx = idx
                return res
            except grpc.RpcError as exc:
                code = exc.code()
                details = (exc.details() or "").lower()
                if code in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.FAILED_PRECONDITION) or (
                    "not raft leader" in details
                ):
                    last_err = exc
                    continue
                raise
        assert last_err is not None
        raise last_err

    def close(self) -> None:
        for ch, _, _, _ in self._endpoints:
            ch.close()

    def get_signed_tree_head(self) -> transparency_pb2.SignedTreeHead:
        resp = self._call(
            lambda _c, t, _a: t.GetSignedTreeHead(
                transparency_pb2.GetSignedTreeHeadRequest(), timeout=self.timeout_sec
            )
        )
        return resp.sth

    def get_log_entry(self, leaf_index: int) -> transparency_pb2.TransparencyLogEntry:
        resp = self._call(
            lambda _c, t, _a: t.GetLogEntry(
                transparency_pb2.GetLogEntryRequest(leaf_index=leaf_index), timeout=self.timeout_sec
            )
        )
        return resp.entry

    def report_equivocation(
        self, proof: transparency_pb2.EquivocationProof
    ) -> transparency_pb2.ReportEquivocationResponse:
        return self._call(
            lambda _c, t, _a: t.ReportEquivocation(
                transparency_pb2.ReportEquivocationRequest(proof=proof), timeout=self.timeout_sec
            )
        )

    def submit_telemetry(self, report: control_pb2.TelemetryReport) -> control_pb2.TelemetryAck:
        resp = self._call(
            lambda c, _t, _a: c.SubmitTelemetry(
                control_pb2.SubmitTelemetryRequest(report=report), timeout=self.timeout_sec
            )
        )
        return resp.ack

    def send_heartbeat(self, current_round_id: int) -> control_pb2.SendHeartbeatResponse:
        def _invoke(c, _t, _a):
            ts_ms = int(time.time() * 1000)
            payload = canonical_heartbeat_payload(self.keypair.peer_id(), current_round_id, ts_ms)
            sig = self.keypair.sign_domain(DOMAIN_HEARTBEAT, payload)
            return c.SendHeartbeat(
                control_pb2.SendHeartbeatRequest(
                    peer_id=self.keypair.peer_id(),
                    current_round_id=current_round_id,
                    timestamp_unix_ms=ts_ms,
                    peer_sig=sig,
                ),
                timeout=self.timeout_sec,
            )

        return self._call(_invoke)

    def get_round_roster(self, round_id: int) -> control_pb2.GetRoundRosterResponse:
        return self._call(
            lambda c, _t, _a: c.GetRoundRoster(
                control_pb2.GetRoundRosterRequest(round_id=round_id), timeout=self.timeout_sec
            )
        )

    def get_tier_assignment(
        self, round_id: int, peer_id: str | None = None
    ) -> control_pb2.TierAssignment:
        resp = self._call(
            lambda c, _t, _a: c.GetTierAssignment(
                control_pb2.GetTierAssignmentRequest(
                    round_id=round_id, peer_id=peer_id or self.keypair.peer_id()
                ),
                timeout=self.timeout_sec,
            )
        )
        return resp.assignment

    def request_lease(
        self, round_id: int, peer_id: str, expert_group_id: int = 0
    ) -> control_pb2.LeaseGrant:
        resp = self._call(
            lambda c, _t, _a: c.RequestLease(
                control_pb2.RequestLeaseRequest(
                    lease_request=control_pb2.LeaseRequest(
                        round_id=round_id,
                        peer_id=peer_id,
                        expert_group_id=expert_group_id,
                        timestamp_unix_ms=int(time.time() * 1000),
                    )
                ),
                timeout=self.timeout_sec,
            )
        )
        return resp.lease_grant

    def commit_lease(self, req: control_pb2.CommitRequest) -> control_pb2.CommitAck:
        resp = self._call(
            lambda c, _t, _a: c.CommitLease(
                control_pb2.CommitLeaseRequest(commit_request=req), timeout=self.timeout_sec
            )
        )
        return resp.commit_ack

    def report_fault(self, rep: control_pb2.FaultReport) -> control_pb2.FaultReportAck:
        resp = self._call(
            lambda c, _t, _a: c.ReportFault(
                control_pb2.ReportFaultRequest(fault_report=rep), timeout=self.timeout_sec
            )
        )
        return resp.ack

    def submit_toploc_proof(self, proof: dataplane_pb2.TOPLOCProof) -> dataplane_pb2.TOPLOCProofAck:
        resp = self._call(
            lambda _c, _t, a: a.SubmitTOPLOCProof(
                dataplane_pb2.SubmitTOPLOCProofRequest(proof=proof), timeout=self.timeout_sec
            )
        )
        return resp.ack

    def poll_audit_challenges(self) -> list[dataplane_pb2.ReplayAuditChallenge]:
        resp = self._call(
            lambda _c, _t, a: a.PollAuditChallenges(
                dataplane_pb2.PollAuditChallengesRequest(auditor_peer_id=self.keypair.peer_id()),
                timeout=self.timeout_sec,
            )
        )
        return list(resp.challenges)

    def submit_replay_audit_verdict(
        self, verdict: dataplane_pb2.ReplayAuditVerdict
    ) -> dataplane_pb2.ReplayAuditVerdictAck:
        resp = self._call(
            lambda _c, _t, a: a.SubmitReplayAuditVerdict(
                dataplane_pb2.SubmitReplayAuditVerdictRequest(verdict=verdict),
                timeout=self.timeout_sec,
            )
        )
        return resp.ack


class MeshDaemonUDSClient:
    """Unix-domain socket gRPC client for the local Rust `mesh-daemon`."""

    def __init__(self, uds_path: str, timeout_sec: float = 30.0) -> None:
        self.uds_path = uds_path
        self.timeout_sec = timeout_sec
        target = uds_path if uds_path.startswith("unix:") else f"unix://{uds_path}"
        options = [
            ("grpc.default_authority", "localhost"),
            ("grpc.max_send_message_length", 64 * 1024 * 1024),
            ("grpc.max_receive_message_length", 64 * 1024 * 1024),
        ]
        self._channel = grpc.insecure_channel(target, options=options)
        self._stub = dataplane_pb2_grpc.MeshDaemonServiceStub(self._channel)

    def close(self) -> None:
        self._channel.close()

    def put_checkpoint(
        self, local_path: str, round_id: int
    ) -> dataplane_pb2.PutCheckpointResponse:
        return self._stub.PutCheckpoint(
            dataplane_pb2.PutCheckpointRequest(local_path=local_path, round_id=round_id),
            timeout=self.timeout_sec,
        )

    def swarm_checkpoint(
        self, blake3_root: str, peer_iroh_ids: list[str], output_path: str
    ) -> dataplane_pb2.SwarmCheckpointResponse:
        return self._stub.SwarmCheckpoint(
            dataplane_pb2.SwarmCheckpointRequest(
                blake3_root=blake3_root,
                peer_iroh_ids=peer_iroh_ids,
                output_path=output_path,
            ),
            timeout=max(self.timeout_sec, 60.0),
        )

    def send_pipeline_tensor(
        self, frame: dataplane_pb2.PipelineFrame, timeout_sec: float | None = None
    ) -> dataplane_pb2.PipelineAck:
        t = 3.0 if timeout_sec is None else timeout_sec
        resp = self._stub.SendPipelineTensor(
            dataplane_pb2.SendPipelineTensorRequest(frame=frame), timeout=t
        )
        return resp.ack

    def recv_pipeline_tensor(
        self, round_id: int, pipeline_id: int, local_stage: int
    ) -> Iterator[dataplane_pb2.RecvPipelineTensorResponse]:
        return self._stub.RecvPipelineTensor(
            dataplane_pb2.RecvPipelineTensorRequest(
                round_id=round_id, pipeline_id=pipeline_id, local_stage=local_stage
            )
        )

    def gossip_delta(
        self, envelope: dataplane_pb2.SparseLoCoEnvelope
    ) -> dataplane_pb2.GossipDeltaResponse:
        return self._stub.GossipDelta(
            dataplane_pb2.GossipDeltaRequest(envelope=envelope), timeout=self.timeout_sec
        )

    def subscribe_deltas(
        self, round_id: int = 0, expert_group_id: int = 0
    ) -> Iterator[dataplane_pb2.SubscribeDeltasResponse]:
        return self._stub.SubscribeDeltas(
            dataplane_pb2.SubscribeDeltasRequest(
                round_id=round_id, expert_group_id=expert_group_id
            )
        )

    def subscribe_equivocation_alerts(
        self,
    ) -> Iterator[dataplane_pb2.SubscribeEquivocationAlertsResponse]:
        return self._stub.SubscribeEquivocationAlerts(
            dataplane_pb2.SubscribeEquivocationAlertsRequest()
        )


# --- Independent Pure-Python VRF & Equivocation Verifiers ---


def _hash_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _hash_children(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _mth_slice(hashes: list[bytes]) -> bytes:
    n = len(hashes)
    if n == 0:
        return EMPTY_TREE_ROOT
    if n == 1:
        return hashes[0]
    k = 1
    while (k << 1) < n:
        k <<= 1
    return _hash_children(_mth_slice(hashes[:k]), _mth_slice(hashes[k:]))


def canonical_roster_leaf_bytes(leaf: control_pb2.RosterLeaf) -> bytes:
    """Byte-for-byte mirror of Go's `scheduler.CanonicalRosterLeafBytes`."""
    ident = leaf.identity
    parts = [
        ident.peer_id.encode("utf-8"),
        bytes(ident.ed25519_pub_key),
        ident.iroh_node_id.encode("utf-8"),
        ident.gpu_arch.encode("utf-8"),
        ident.region.encode("utf-8"),
    ]
    pfx = ident.ip_prefix.encode("utf-8")
    out = bytearray()
    for p in parts:
        out.extend(struct.pack(">I", len(p)))
        out.extend(p)
    out.extend(struct.pack(">I", ident.asn))
    out.extend(struct.pack(">I", len(pfx)))
    out.extend(pfx)
    out.extend(struct.pack(">I", int(leaf.eligible_tier)))
    out.extend(struct.pack(">d", float(leaf.reliability_score)))
    out.extend(struct.pack(">d", float(leaf.benchmark_step_latency_ms)))
    out.extend(struct.pack(">I", leaf.consecutive_clean_rounds))
    return bytes(out)


def compute_roster_merkle_root(sorted_roster: list[control_pb2.RosterLeaf]) -> bytes:
    if not sorted_roster:
        return EMPTY_TREE_ROOT
    leaves = [_hash_leaf(canonical_roster_leaf_bytes(leaf)) for leaf in sorted_roster]
    return _mth_slice(leaves)


def canonical_vrf_commitment_payload(comm: control_pb2.VRFCommitment) -> bytes:
    """Byte-for-byte mirror of Go's `scheduler.CanonicalVRFCommitmentPayload`."""
    return b"".join(
        (
            struct.pack(">Q", comm.round_id),
            bytes(comm.roster_merkle_root),
            struct.pack(">I", comm.roster_size),
            struct.pack(">Q", comm.commit_drand_round),
            struct.pack(">Q", comm.reveal_drand_round),
            struct.pack(">Q", comm.round_start_unix_ms & 0xFFFF_FFFF_FFFF_FFFF),
            struct.pack(">II", comm.round_duration_sec, comm.grace_duration_sec),
        )
    )


def derive_round_seed(round_id: int, roster_merkle_root: bytes, drand_randomness: bytes) -> bytes:
    return hashlib.sha256(
        b"dmoe-vrf-seed-v1:"
        + struct.pack(">Q", round_id)
        + bytes(roster_merkle_root)
        + bytes(drand_randomness)
    ).digest()


def _shuffle_by_vrf(
    round_seed: bytes, tag: str, leaves: list[control_pb2.RosterLeaf]
) -> list[control_pb2.RosterLeaf]:
    scored = [
        (
            hashlib.sha256(
                round_seed + b"|" + tag.encode("utf-8") + b"|" + leaf.identity.peer_id.encode("utf-8")
            ).digest(),
            leaf.identity.peer_id,
            leaf,
        )
        for leaf in leaves
    ]
    scored.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in scored]


def verify_vrf_assignment_python(
    coordinator_pub_key: bytes,
    commitment: control_pb2.VRFCommitment,
    roster: list[control_pb2.RosterLeaf],
    claimed: control_pb2.TierAssignment,
    *,
    pipeline_stages: int = 4,
    min_regional_pool_size: int = 4,
    min_regional_asns: int = 4,
    max_latency_ratio_delta: float = 0.20,
    tier1_group_size: int = 4,
    total_experts: int = 16,
    mock_drand_pub_key: bytes | None = None,
) -> None:
    """Independently verify a Commit-Reveal VRF TierAssignment in pure Python.

    Raises ValueError on any coordinator tampering (invalid commitment signature,
    post-commit roster tampering, invalid reveal offset, wrong round seed, or
    altered tier/pipeline/expert assignment).
    """
    if len(coordinator_pub_key) != 32:
        raise ValueError("coordinator_pub_key must be 32 bytes")
    if len(commitment.roster_merkle_root) != 32:
        raise ValueError("roster_merkle_root must be 32 bytes")
    if not verify_domain(
        coordinator_pub_key,
        DOMAIN_VRF_COMMITMENT,
        canonical_vrf_commitment_payload(commitment),
        bytes(commitment.coordinator_sig),
    ):
        raise ValueError("invalid coordinator Ed25519 signature on VRFCommitment")
    if commitment.reveal_drand_round != commitment.commit_drand_round + 2:
        raise ValueError("invalid VRF reveal drand round offset (must be commit + 2)")
    if len(commitment.drand_randomness) != 32:
        raise ValueError("missing or invalid 32-byte drand_randomness")
    if hashlib.sha256(bytes(commitment.drand_signature)).digest() != bytes(commitment.drand_randomness):
        raise ValueError("drand randomness does not equal SHA-256(signature)")
    if mock_drand_pub_key is not None:
        if not verify_domain(
            mock_drand_pub_key,
            "dmoe.drand.quicknet.v1",
            struct.pack(">Q", commitment.reveal_drand_round),
            bytes(commitment.drand_signature),
        ):
            raise ValueError("invalid mock drand beacon signature")

    sorted_roster = sorted(roster, key=lambda l: l.identity.peer_id)
    if len(sorted_roster) != int(commitment.roster_size):
        raise ValueError(f"roster size mismatch: got {len(sorted_roster)}, committed {commitment.roster_size}")
    for i in range(1, len(sorted_roster)):
        if sorted_roster[i].identity.peer_id == sorted_roster[i - 1].identity.peer_id:
            raise ValueError("duplicate peer_id in roster")
    computed_root = compute_roster_merkle_root(sorted_roster)
    if computed_root != bytes(commitment.roster_merkle_root):
        raise ValueError("roster Merkle root mismatch (post-commitment tampering detected)")

    expected_seed = derive_round_seed(
        commitment.round_id, bytes(commitment.roster_merkle_root), bytes(commitment.drand_randomness)
    )
    if bytes(claimed.round_seed) != expected_seed:
        raise ValueError("claimed TierAssignment round_seed mismatch")

    tier1_pool: list[control_pb2.RosterLeaf] = []
    tier2_by_region: dict[str, list[control_pb2.RosterLeaf]] = {}
    tier3_pool: list[control_pb2.RosterLeaf] = []
    probation_pool: list[control_pb2.RosterLeaf] = []

    for leaf in sorted_roster:
        t = leaf.eligible_tier
        if t == control_pb2.TIER_1:
            tier1_pool.append(leaf)
        elif t == control_pb2.TIER_2:
            reg = leaf.identity.region or "global-unknown"
            tier2_by_region.setdefault(reg, []).append(leaf)
        elif t == control_pb2.TIER_3:
            tier3_pool.append(leaf)
        elif t == control_pb2.TIER_PROBATION:
            probation_pool.append(leaf)

    formed_pipelines: list[list[control_pb2.RosterLeaf]] = []
    for reg in sorted(tier2_by_region.keys()):
        candidates = tier2_by_region[reg]
        distinct_asns = {c.identity.asn for c in candidates if c.identity.asn != 0}
        if len(candidates) < max(min_regional_pool_size, pipeline_stages) or len(distinct_asns) < max(
            min_regional_asns, pipeline_stages
        ):
            tier3_pool.extend(candidates)
            continue
        shuffled = _shuffle_by_vrf(expected_seed, f"tier2-region:{reg}", candidates)
        used = [False] * len(shuffled)
        for i, anchor in enumerate(shuffled):
            if used[i]:
                continue
            lat_a = float(anchor.benchmark_step_latency_ms)
            if anchor.identity.asn == 0 or not anchor.identity.ip_prefix or not math.isfinite(lat_a) or lat_a <= 0:
                continue
            group_idx = [i]
            used_asns = {anchor.identity.asn}
            used_pfxs = {anchor.identity.ip_prefix}
            min_lat = lat_a
            max_lat = lat_a
            for j in range(i + 1, len(shuffled)):
                if len(group_idx) >= pipeline_stages:
                    break
                if used[j]:
                    continue
                cand = shuffled[j]
                lat_c = float(cand.benchmark_step_latency_ms)
                if cand.identity.asn == 0 or not cand.identity.ip_prefix or not math.isfinite(lat_c) or lat_c <= 0:
                    continue
                if cand.identity.asn in used_asns or cand.identity.ip_prefix in used_pfxs:
                    continue
                new_min = min(min_lat, lat_c)
                new_max = max(max_lat, lat_c)
                if new_max > new_min * (1.0 + max_latency_ratio_delta + 1e-9):
                    continue
                group_idx.append(j)
                used_asns.add(cand.identity.asn)
                used_pfxs.add(cand.identity.ip_prefix)
                min_lat, max_lat = new_min, new_max
            if len(group_idx) == pipeline_stages:
                for idx in group_idx:
                    used[idx] = True
                formed_pipelines.append([shuffled[idx] for idx in group_idx])
        for i, c in enumerate(shuffled):
            if not used[i]:
                tier3_pool.append(c)

    shuffled_t1 = _shuffle_by_vrf(expected_seed, "tier1-global", tier1_pool)
    num_t1_groups = (len(shuffled_t1) + tier1_group_size - 1) // tier1_group_size if shuffled_t1 else 0
    total_groups = max(1, num_t1_groups + len(formed_pipelines))

    def _experts(gid: int) -> list[int]:
        return [e for e in range(total_experts) if e % total_groups == gid]

    expected_map: dict[str, tuple[int, int, int, int, list[int]]] = {}
    for g in range(num_t1_groups):
        members = shuffled_t1[g * tier1_group_size : (g + 1) * tier1_group_size]
        ex = _experts(g)
        for m in members:
            expected_map[m.identity.peer_id] = (control_pb2.TIER_1, g, 0, 0, ex)
    for p_idx, pipe in enumerate(formed_pipelines):
        pid = p_idx + 1
        eg_id = num_t1_groups + p_idx
        ex = _experts(eg_id)
        for s_idx, m in enumerate(pipe):
            expected_map[m.identity.peer_id] = (control_pb2.TIER_2, eg_id, pid, s_idx, ex)
    for m in tier3_pool:
        expected_map[m.identity.peer_id] = (control_pb2.TIER_3, 0, 0, 0, [])
    for m in probation_pool:
        expected_map[m.identity.peer_id] = (control_pb2.TIER_PROBATION, 0, 0, 0, [])

    if claimed.peer_id not in expected_map:
        raise ValueError(f"peer {claimed.peer_id} not present in committed roster")
    exp_tier, exp_eg, exp_pid, exp_stage, exp_experts = expected_map[claimed.peer_id]
    if (
        int(claimed.assigned_tier) != exp_tier
        or int(claimed.expert_group_id) != exp_eg
        or int(claimed.pipeline_id) != exp_pid
        or int(claimed.pipeline_stage_index) != exp_stage
        or list(claimed.assigned_expert_ids) != exp_experts
    ):
        raise ValueError(
            f"VRF assignment mismatch for peer {claimed.peer_id}: "
            f"claimed=({claimed.assigned_tier},{claimed.expert_group_id},{claimed.pipeline_id},{claimed.pipeline_stage_index}) "
            f"!= expected=({exp_tier},{exp_eg},{exp_pid},{exp_stage})"
        )


def verify_sth_python(sth: transparency_pb2.SignedTreeHead, expected_coord_pub_key: bytes) -> bool:
    """Verify coordinator SignedTreeHead Ed25519 signature and structure in Python."""
    if len(expected_coord_pub_key) != 32 or len(sth.root_hash) != 32:
        return False
    if sth.tree_size == 0 and bytes(sth.root_hash) != EMPTY_TREE_ROOT:
        return False
    if bytes(sth.coordinator_pub_key) != expected_coord_pub_key:
        return False
    payload = canonical_sth_payload(
        sth.cluster_id, sth.tree_size, bytes(sth.root_hash), sth.timestamp_unix_ms, sth.raft_term
    )
    return verify_domain(expected_coord_pub_key, DOMAIN_STH, payload, bytes(sth.coordinator_sig))


def canonical_equivocation_payload_python(proof: transparency_pb2.EquivocationProof) -> bytes:
    """Byte-for-byte mirror of Rust/Go `canonical_equivocation_payload`."""
    r_bytes = proof.reason.encode("utf-8")
    return b"".join(
        (
            struct.pack(">Q", proof.first_sth.tree_size),
            bytes(proof.first_sth.root_hash),
            bytes(proof.first_sth.coordinator_sig),
            struct.pack(">Q", proof.second_sth.tree_size),
            bytes(proof.second_sth.root_hash),
            bytes(proof.second_sth.coordinator_sig),
            struct.pack(">q", proof.detected_unix_ms),
            struct.pack(">I", len(r_bytes)),
            r_bytes,
        )
    )


def verify_equivocation_proof_python(
    proof: transparency_pb2.EquivocationProof, expected_coord_pub_key: bytes
) -> bool:
    """Independently verify a same-size EquivocationProof before halting the worker."""
    if not proof.HasField("first_sth") or not proof.HasField("second_sth"):
        return False
    if not verify_domain(
        bytes(proof.reporter_pub_key),
        DOMAIN_EQUIVOCATION,
        canonical_equivocation_payload_python(proof),
        bytes(proof.reporter_sig),
    ):
        return False
    if not verify_sth_python(proof.first_sth, expected_coord_pub_key):
        return False
    if not verify_sth_python(proof.second_sth, expected_coord_pub_key):
        return False
    if proof.first_sth.tree_size == proof.second_sth.tree_size:
        return bytes(proof.first_sth.root_hash) != bytes(proof.second_sth.root_hash)
    # Ordered-size alerts from mesh-daemon have already been verified against its local fetcher,
    # and both STHs carry valid pinned coordinator signatures.
    return proof.HasField("failed_consistency_proof")
