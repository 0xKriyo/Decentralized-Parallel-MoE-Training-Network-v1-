from . import transparency_pb2 as _transparency_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class Tier(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    TIER_UNSPECIFIED: _ClassVar[Tier]
    TIER_1: _ClassVar[Tier]
    TIER_2: _ClassVar[Tier]
    TIER_3: _ClassVar[Tier]
    TIER_PROBATION: _ClassVar[Tier]

class PeerStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PEER_STATUS_UNSPECIFIED: _ClassVar[PeerStatus]
    PEER_STATUS_PROBATION: _ClassVar[PeerStatus]
    PEER_STATUS_ACTIVE: _ClassVar[PeerStatus]
    PEER_STATUS_DEMOTED: _ClassVar[PeerStatus]
    PEER_STATUS_EVICTED: _ClassVar[PeerStatus]

class CommitStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    COMMIT_STATUS_UNSPECIFIED: _ClassVar[CommitStatus]
    COMMIT_STATUS_ACCEPTED: _ClassVar[CommitStatus]
    COMMIT_STATUS_REJECT_STALE: _ClassVar[CommitStatus]
    COMMIT_STATUS_REJECT_INVALID: _ClassVar[CommitStatus]

class PipelineCompressionMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PIPELINE_COMPRESSION_MODE_UNSPECIFIED: _ClassVar[PipelineCompressionMode]
    PIPELINE_COMPRESSION_MODE_SUBSPACE: _ClassVar[PipelineCompressionMode]
    PIPELINE_COMPRESSION_MODE_SHARED_PRF: _ClassVar[PipelineCompressionMode]
TIER_UNSPECIFIED: Tier
TIER_1: Tier
TIER_2: Tier
TIER_3: Tier
TIER_PROBATION: Tier
PEER_STATUS_UNSPECIFIED: PeerStatus
PEER_STATUS_PROBATION: PeerStatus
PEER_STATUS_ACTIVE: PeerStatus
PEER_STATUS_DEMOTED: PeerStatus
PEER_STATUS_EVICTED: PeerStatus
COMMIT_STATUS_UNSPECIFIED: CommitStatus
COMMIT_STATUS_ACCEPTED: CommitStatus
COMMIT_STATUS_REJECT_STALE: CommitStatus
COMMIT_STATUS_REJECT_INVALID: CommitStatus
PIPELINE_COMPRESSION_MODE_UNSPECIFIED: PipelineCompressionMode
PIPELINE_COMPRESSION_MODE_SUBSPACE: PipelineCompressionMode
PIPELINE_COMPRESSION_MODE_SHARED_PRF: PipelineCompressionMode

class PeerIdentity(_message.Message):
    __slots__ = ("peer_id", "ed25519_pub_key", "iroh_node_id", "direct_addrs", "gpu_arch", "region", "asn", "ip_prefix")
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    ED25519_PUB_KEY_FIELD_NUMBER: _ClassVar[int]
    IROH_NODE_ID_FIELD_NUMBER: _ClassVar[int]
    DIRECT_ADDRS_FIELD_NUMBER: _ClassVar[int]
    GPU_ARCH_FIELD_NUMBER: _ClassVar[int]
    REGION_FIELD_NUMBER: _ClassVar[int]
    ASN_FIELD_NUMBER: _ClassVar[int]
    IP_PREFIX_FIELD_NUMBER: _ClassVar[int]
    peer_id: str
    ed25519_pub_key: bytes
    iroh_node_id: str
    direct_addrs: _containers.RepeatedScalarFieldContainer[str]
    gpu_arch: str
    region: str
    asn: int
    ip_prefix: str
    def __init__(self, peer_id: _Optional[str] = ..., ed25519_pub_key: _Optional[bytes] = ..., iroh_node_id: _Optional[str] = ..., direct_addrs: _Optional[_Iterable[str]] = ..., gpu_arch: _Optional[str] = ..., region: _Optional[str] = ..., asn: _Optional[int] = ..., ip_prefix: _Optional[str] = ...) -> None: ...

class PeerRttSample(_message.Message):
    __slots__ = ("target_peer_id", "rtt_ms", "jitter_p95_ms")
    TARGET_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    RTT_MS_FIELD_NUMBER: _ClassVar[int]
    JITTER_P95_MS_FIELD_NUMBER: _ClassVar[int]
    target_peer_id: str
    rtt_ms: float
    jitter_p95_ms: float
    def __init__(self, target_peer_id: _Optional[str] = ..., rtt_ms: _Optional[float] = ..., jitter_p95_ms: _Optional[float] = ...) -> None: ...

class TelemetryReport(_message.Message):
    __slots__ = ("identity", "timestamp_unix_ms", "vram_mb", "system_ram_mb", "sustained_upload_mbps", "sustained_download_mbps", "rtt_to_coordinator_ms", "jitter_p95_ms", "benchmark_step_latency_ms", "peer_rtts", "gpu_temp_celsius", "current_round_id", "peer_sig")
    IDENTITY_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    VRAM_MB_FIELD_NUMBER: _ClassVar[int]
    SYSTEM_RAM_MB_FIELD_NUMBER: _ClassVar[int]
    SUSTAINED_UPLOAD_MBPS_FIELD_NUMBER: _ClassVar[int]
    SUSTAINED_DOWNLOAD_MBPS_FIELD_NUMBER: _ClassVar[int]
    RTT_TO_COORDINATOR_MS_FIELD_NUMBER: _ClassVar[int]
    JITTER_P95_MS_FIELD_NUMBER: _ClassVar[int]
    BENCHMARK_STEP_LATENCY_MS_FIELD_NUMBER: _ClassVar[int]
    PEER_RTTS_FIELD_NUMBER: _ClassVar[int]
    GPU_TEMP_CELSIUS_FIELD_NUMBER: _ClassVar[int]
    CURRENT_ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_SIG_FIELD_NUMBER: _ClassVar[int]
    identity: PeerIdentity
    timestamp_unix_ms: int
    vram_mb: int
    system_ram_mb: int
    sustained_upload_mbps: float
    sustained_download_mbps: float
    rtt_to_coordinator_ms: float
    jitter_p95_ms: float
    benchmark_step_latency_ms: float
    peer_rtts: _containers.RepeatedCompositeFieldContainer[PeerRttSample]
    gpu_temp_celsius: float
    current_round_id: int
    peer_sig: bytes
    def __init__(self, identity: _Optional[_Union[PeerIdentity, _Mapping]] = ..., timestamp_unix_ms: _Optional[int] = ..., vram_mb: _Optional[int] = ..., system_ram_mb: _Optional[int] = ..., sustained_upload_mbps: _Optional[float] = ..., sustained_download_mbps: _Optional[float] = ..., rtt_to_coordinator_ms: _Optional[float] = ..., jitter_p95_ms: _Optional[float] = ..., benchmark_step_latency_ms: _Optional[float] = ..., peer_rtts: _Optional[_Iterable[_Union[PeerRttSample, _Mapping]]] = ..., gpu_temp_celsius: _Optional[float] = ..., current_round_id: _Optional[int] = ..., peer_sig: _Optional[bytes] = ...) -> None: ...

class TelemetryAck(_message.Message):
    __slots__ = ("accepted", "current_tier", "status", "reliability_score", "consecutive_clean_rounds", "latest_sth")
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    CURRENT_TIER_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    RELIABILITY_SCORE_FIELD_NUMBER: _ClassVar[int]
    CONSECUTIVE_CLEAN_ROUNDS_FIELD_NUMBER: _ClassVar[int]
    LATEST_STH_FIELD_NUMBER: _ClassVar[int]
    accepted: bool
    current_tier: Tier
    status: PeerStatus
    reliability_score: float
    consecutive_clean_rounds: int
    latest_sth: _transparency_pb2.SignedTreeHead
    def __init__(self, accepted: _Optional[bool] = ..., current_tier: _Optional[_Union[Tier, str]] = ..., status: _Optional[_Union[PeerStatus, str]] = ..., reliability_score: _Optional[float] = ..., consecutive_clean_rounds: _Optional[int] = ..., latest_sth: _Optional[_Union[_transparency_pb2.SignedTreeHead, _Mapping]] = ...) -> None: ...

class RosterLeaf(_message.Message):
    __slots__ = ("identity", "eligible_tier", "reliability_score", "benchmark_step_latency_ms", "consecutive_clean_rounds")
    IDENTITY_FIELD_NUMBER: _ClassVar[int]
    ELIGIBLE_TIER_FIELD_NUMBER: _ClassVar[int]
    RELIABILITY_SCORE_FIELD_NUMBER: _ClassVar[int]
    BENCHMARK_STEP_LATENCY_MS_FIELD_NUMBER: _ClassVar[int]
    CONSECUTIVE_CLEAN_ROUNDS_FIELD_NUMBER: _ClassVar[int]
    identity: PeerIdentity
    eligible_tier: Tier
    reliability_score: float
    benchmark_step_latency_ms: float
    consecutive_clean_rounds: int
    def __init__(self, identity: _Optional[_Union[PeerIdentity, _Mapping]] = ..., eligible_tier: _Optional[_Union[Tier, str]] = ..., reliability_score: _Optional[float] = ..., benchmark_step_latency_ms: _Optional[float] = ..., consecutive_clean_rounds: _Optional[int] = ...) -> None: ...

class VRFCommitment(_message.Message):
    __slots__ = ("round_id", "roster_merkle_root", "roster_size", "commit_drand_round", "reveal_drand_round", "drand_randomness", "drand_signature", "round_start_unix_ms", "round_duration_sec", "grace_duration_sec", "log_leaf_index", "coordinator_sig")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    ROSTER_MERKLE_ROOT_FIELD_NUMBER: _ClassVar[int]
    ROSTER_SIZE_FIELD_NUMBER: _ClassVar[int]
    COMMIT_DRAND_ROUND_FIELD_NUMBER: _ClassVar[int]
    REVEAL_DRAND_ROUND_FIELD_NUMBER: _ClassVar[int]
    DRAND_RANDOMNESS_FIELD_NUMBER: _ClassVar[int]
    DRAND_SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    ROUND_START_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    ROUND_DURATION_SEC_FIELD_NUMBER: _ClassVar[int]
    GRACE_DURATION_SEC_FIELD_NUMBER: _ClassVar[int]
    LOG_LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    COORDINATOR_SIG_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    roster_merkle_root: bytes
    roster_size: int
    commit_drand_round: int
    reveal_drand_round: int
    drand_randomness: bytes
    drand_signature: bytes
    round_start_unix_ms: int
    round_duration_sec: int
    grace_duration_sec: int
    log_leaf_index: int
    coordinator_sig: bytes
    def __init__(self, round_id: _Optional[int] = ..., roster_merkle_root: _Optional[bytes] = ..., roster_size: _Optional[int] = ..., commit_drand_round: _Optional[int] = ..., reveal_drand_round: _Optional[int] = ..., drand_randomness: _Optional[bytes] = ..., drand_signature: _Optional[bytes] = ..., round_start_unix_ms: _Optional[int] = ..., round_duration_sec: _Optional[int] = ..., grace_duration_sec: _Optional[int] = ..., log_leaf_index: _Optional[int] = ..., coordinator_sig: _Optional[bytes] = ...) -> None: ...

class PipelineStagePeer(_message.Message):
    __slots__ = ("stage_index", "peer_id", "ed25519_pub_key", "iroh_node_id", "asn", "ip_prefix", "benchmark_step_latency_ms")
    STAGE_INDEX_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    ED25519_PUB_KEY_FIELD_NUMBER: _ClassVar[int]
    IROH_NODE_ID_FIELD_NUMBER: _ClassVar[int]
    ASN_FIELD_NUMBER: _ClassVar[int]
    IP_PREFIX_FIELD_NUMBER: _ClassVar[int]
    BENCHMARK_STEP_LATENCY_MS_FIELD_NUMBER: _ClassVar[int]
    stage_index: int
    peer_id: str
    ed25519_pub_key: bytes
    iroh_node_id: str
    asn: int
    ip_prefix: str
    benchmark_step_latency_ms: float
    def __init__(self, stage_index: _Optional[int] = ..., peer_id: _Optional[str] = ..., ed25519_pub_key: _Optional[bytes] = ..., iroh_node_id: _Optional[str] = ..., asn: _Optional[int] = ..., ip_prefix: _Optional[str] = ..., benchmark_step_latency_ms: _Optional[float] = ...) -> None: ...

class TierAssignment(_message.Message):
    __slots__ = ("round_id", "peer_id", "assigned_tier", "expert_group_id", "assigned_expert_ids", "pipeline_id", "pipeline_stage_index", "pipeline_peers", "expert_group_peers", "compression_mode", "round_seed", "checkpoint_blake3_root", "vrf_commitment", "latest_sth")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    ASSIGNED_TIER_FIELD_NUMBER: _ClassVar[int]
    EXPERT_GROUP_ID_FIELD_NUMBER: _ClassVar[int]
    ASSIGNED_EXPERT_IDS_FIELD_NUMBER: _ClassVar[int]
    PIPELINE_ID_FIELD_NUMBER: _ClassVar[int]
    PIPELINE_STAGE_INDEX_FIELD_NUMBER: _ClassVar[int]
    PIPELINE_PEERS_FIELD_NUMBER: _ClassVar[int]
    EXPERT_GROUP_PEERS_FIELD_NUMBER: _ClassVar[int]
    COMPRESSION_MODE_FIELD_NUMBER: _ClassVar[int]
    ROUND_SEED_FIELD_NUMBER: _ClassVar[int]
    CHECKPOINT_BLAKE3_ROOT_FIELD_NUMBER: _ClassVar[int]
    VRF_COMMITMENT_FIELD_NUMBER: _ClassVar[int]
    LATEST_STH_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    peer_id: str
    assigned_tier: Tier
    expert_group_id: int
    assigned_expert_ids: _containers.RepeatedScalarFieldContainer[int]
    pipeline_id: int
    pipeline_stage_index: int
    pipeline_peers: _containers.RepeatedCompositeFieldContainer[PipelineStagePeer]
    expert_group_peers: _containers.RepeatedCompositeFieldContainer[PeerIdentity]
    compression_mode: PipelineCompressionMode
    round_seed: bytes
    checkpoint_blake3_root: str
    vrf_commitment: VRFCommitment
    latest_sth: _transparency_pb2.SignedTreeHead
    def __init__(self, round_id: _Optional[int] = ..., peer_id: _Optional[str] = ..., assigned_tier: _Optional[_Union[Tier, str]] = ..., expert_group_id: _Optional[int] = ..., assigned_expert_ids: _Optional[_Iterable[int]] = ..., pipeline_id: _Optional[int] = ..., pipeline_stage_index: _Optional[int] = ..., pipeline_peers: _Optional[_Iterable[_Union[PipelineStagePeer, _Mapping]]] = ..., expert_group_peers: _Optional[_Iterable[_Union[PeerIdentity, _Mapping]]] = ..., compression_mode: _Optional[_Union[PipelineCompressionMode, str]] = ..., round_seed: _Optional[bytes] = ..., checkpoint_blake3_root: _Optional[str] = ..., vrf_commitment: _Optional[_Union[VRFCommitment, _Mapping]] = ..., latest_sth: _Optional[_Union[_transparency_pb2.SignedTreeHead, _Mapping]] = ...) -> None: ...

class LeaseRequest(_message.Message):
    __slots__ = ("round_id", "peer_id", "expert_group_id", "max_tokens", "timestamp_unix_ms", "peer_sig")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    EXPERT_GROUP_ID_FIELD_NUMBER: _ClassVar[int]
    MAX_TOKENS_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    PEER_SIG_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    peer_id: str
    expert_group_id: int
    max_tokens: int
    timestamp_unix_ms: int
    peer_sig: bytes
    def __init__(self, round_id: _Optional[int] = ..., peer_id: _Optional[str] = ..., expert_group_id: _Optional[int] = ..., max_tokens: _Optional[int] = ..., timestamp_unix_ms: _Optional[int] = ..., peer_sig: _Optional[bytes] = ...) -> None: ...

class LeaseGrant(_message.Message):
    __slots__ = ("granted", "round_id", "shard_id", "fencing_token", "dataset_offset", "token_count", "issued_unix_ms", "expires_unix_ms", "coordinator_sig")
    GRANTED_FIELD_NUMBER: _ClassVar[int]
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    SHARD_ID_FIELD_NUMBER: _ClassVar[int]
    FENCING_TOKEN_FIELD_NUMBER: _ClassVar[int]
    DATASET_OFFSET_FIELD_NUMBER: _ClassVar[int]
    TOKEN_COUNT_FIELD_NUMBER: _ClassVar[int]
    ISSUED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    COORDINATOR_SIG_FIELD_NUMBER: _ClassVar[int]
    granted: bool
    round_id: int
    shard_id: str
    fencing_token: int
    dataset_offset: int
    token_count: int
    issued_unix_ms: int
    expires_unix_ms: int
    coordinator_sig: bytes
    def __init__(self, granted: _Optional[bool] = ..., round_id: _Optional[int] = ..., shard_id: _Optional[str] = ..., fencing_token: _Optional[int] = ..., dataset_offset: _Optional[int] = ..., token_count: _Optional[int] = ..., issued_unix_ms: _Optional[int] = ..., expires_unix_ms: _Optional[int] = ..., coordinator_sig: _Optional[bytes] = ...) -> None: ...

class CommitRequest(_message.Message):
    __slots__ = ("round_id", "peer_id", "shard_id", "fencing_token", "tokens_processed", "step_state_hash", "timestamp_unix_ms", "peer_sig")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SHARD_ID_FIELD_NUMBER: _ClassVar[int]
    FENCING_TOKEN_FIELD_NUMBER: _ClassVar[int]
    TOKENS_PROCESSED_FIELD_NUMBER: _ClassVar[int]
    STEP_STATE_HASH_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    PEER_SIG_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    peer_id: str
    shard_id: str
    fencing_token: int
    tokens_processed: int
    step_state_hash: bytes
    timestamp_unix_ms: int
    peer_sig: bytes
    def __init__(self, round_id: _Optional[int] = ..., peer_id: _Optional[str] = ..., shard_id: _Optional[str] = ..., fencing_token: _Optional[int] = ..., tokens_processed: _Optional[int] = ..., step_state_hash: _Optional[bytes] = ..., timestamp_unix_ms: _Optional[int] = ..., peer_sig: _Optional[bytes] = ...) -> None: ...

class CommitAck(_message.Message):
    __slots__ = ("status", "round_id", "peer_id", "shard_id", "fencing_token", "tokens_processed", "current_highest_token", "log_leaf_index", "coordinator_sig", "latest_sth")
    STATUS_FIELD_NUMBER: _ClassVar[int]
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SHARD_ID_FIELD_NUMBER: _ClassVar[int]
    FENCING_TOKEN_FIELD_NUMBER: _ClassVar[int]
    TOKENS_PROCESSED_FIELD_NUMBER: _ClassVar[int]
    CURRENT_HIGHEST_TOKEN_FIELD_NUMBER: _ClassVar[int]
    LOG_LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    COORDINATOR_SIG_FIELD_NUMBER: _ClassVar[int]
    LATEST_STH_FIELD_NUMBER: _ClassVar[int]
    status: CommitStatus
    round_id: int
    peer_id: str
    shard_id: str
    fencing_token: int
    tokens_processed: int
    current_highest_token: int
    log_leaf_index: int
    coordinator_sig: bytes
    latest_sth: _transparency_pb2.SignedTreeHead
    def __init__(self, status: _Optional[_Union[CommitStatus, str]] = ..., round_id: _Optional[int] = ..., peer_id: _Optional[str] = ..., shard_id: _Optional[str] = ..., fencing_token: _Optional[int] = ..., tokens_processed: _Optional[int] = ..., current_highest_token: _Optional[int] = ..., log_leaf_index: _Optional[int] = ..., coordinator_sig: _Optional[bytes] = ..., latest_sth: _Optional[_Union[_transparency_pb2.SignedTreeHead, _Mapping]] = ...) -> None: ...

class FaultReport(_message.Message):
    __slots__ = ("round_id", "pipeline_id", "reporter_peer_id", "reporter_stage_index", "accused_peer_id", "accused_stage_index", "fault_reason", "detected_unix_ms", "reporter_pub_key", "reporter_sig")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PIPELINE_ID_FIELD_NUMBER: _ClassVar[int]
    REPORTER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    REPORTER_STAGE_INDEX_FIELD_NUMBER: _ClassVar[int]
    ACCUSED_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    ACCUSED_STAGE_INDEX_FIELD_NUMBER: _ClassVar[int]
    FAULT_REASON_FIELD_NUMBER: _ClassVar[int]
    DETECTED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    REPORTER_PUB_KEY_FIELD_NUMBER: _ClassVar[int]
    REPORTER_SIG_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    pipeline_id: int
    reporter_peer_id: str
    reporter_stage_index: int
    accused_peer_id: str
    accused_stage_index: int
    fault_reason: str
    detected_unix_ms: int
    reporter_pub_key: bytes
    reporter_sig: bytes
    def __init__(self, round_id: _Optional[int] = ..., pipeline_id: _Optional[int] = ..., reporter_peer_id: _Optional[str] = ..., reporter_stage_index: _Optional[int] = ..., accused_peer_id: _Optional[str] = ..., accused_stage_index: _Optional[int] = ..., fault_reason: _Optional[str] = ..., detected_unix_ms: _Optional[int] = ..., reporter_pub_key: _Optional[bytes] = ..., reporter_sig: _Optional[bytes] = ...) -> None: ...

class FaultReportAck(_message.Message):
    __slots__ = ("accepted", "penalty_applied", "spillover_to_tier3", "latest_sth")
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    PENALTY_APPLIED_FIELD_NUMBER: _ClassVar[int]
    SPILLOVER_TO_TIER3_FIELD_NUMBER: _ClassVar[int]
    LATEST_STH_FIELD_NUMBER: _ClassVar[int]
    accepted: bool
    penalty_applied: bool
    spillover_to_tier3: bool
    latest_sth: _transparency_pb2.SignedTreeHead
    def __init__(self, accepted: _Optional[bool] = ..., penalty_applied: _Optional[bool] = ..., spillover_to_tier3: _Optional[bool] = ..., latest_sth: _Optional[_Union[_transparency_pb2.SignedTreeHead, _Mapping]] = ...) -> None: ...

class GetRoundRosterRequest(_message.Message):
    __slots__ = ("round_id",)
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    def __init__(self, round_id: _Optional[int] = ...) -> None: ...

class GetRoundRosterResponse(_message.Message):
    __slots__ = ("vrf_commitment", "roster", "latest_sth")
    VRF_COMMITMENT_FIELD_NUMBER: _ClassVar[int]
    ROSTER_FIELD_NUMBER: _ClassVar[int]
    LATEST_STH_FIELD_NUMBER: _ClassVar[int]
    vrf_commitment: VRFCommitment
    roster: _containers.RepeatedCompositeFieldContainer[RosterLeaf]
    latest_sth: _transparency_pb2.SignedTreeHead
    def __init__(self, vrf_commitment: _Optional[_Union[VRFCommitment, _Mapping]] = ..., roster: _Optional[_Iterable[_Union[RosterLeaf, _Mapping]]] = ..., latest_sth: _Optional[_Union[_transparency_pb2.SignedTreeHead, _Mapping]] = ...) -> None: ...

class GetTierAssignmentRequest(_message.Message):
    __slots__ = ("round_id", "peer_id")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    peer_id: str
    def __init__(self, round_id: _Optional[int] = ..., peer_id: _Optional[str] = ...) -> None: ...

class GetTierAssignmentResponse(_message.Message):
    __slots__ = ("assignment",)
    ASSIGNMENT_FIELD_NUMBER: _ClassVar[int]
    assignment: TierAssignment
    def __init__(self, assignment: _Optional[_Union[TierAssignment, _Mapping]] = ...) -> None: ...

class SubmitTelemetryRequest(_message.Message):
    __slots__ = ("report",)
    REPORT_FIELD_NUMBER: _ClassVar[int]
    report: TelemetryReport
    def __init__(self, report: _Optional[_Union[TelemetryReport, _Mapping]] = ...) -> None: ...

class SubmitTelemetryResponse(_message.Message):
    __slots__ = ("ack",)
    ACK_FIELD_NUMBER: _ClassVar[int]
    ack: TelemetryAck
    def __init__(self, ack: _Optional[_Union[TelemetryAck, _Mapping]] = ...) -> None: ...

class SendHeartbeatRequest(_message.Message):
    __slots__ = ("peer_id", "current_round_id", "timestamp_unix_ms", "peer_sig")
    PEER_ID_FIELD_NUMBER: _ClassVar[int]
    CURRENT_ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    PEER_SIG_FIELD_NUMBER: _ClassVar[int]
    peer_id: str
    current_round_id: int
    timestamp_unix_ms: int
    peer_sig: bytes
    def __init__(self, peer_id: _Optional[str] = ..., current_round_id: _Optional[int] = ..., timestamp_unix_ms: _Optional[int] = ..., peer_sig: _Optional[bytes] = ...) -> None: ...

class SendHeartbeatResponse(_message.Message):
    __slots__ = ("alive", "active_round_id", "latest_sth")
    ALIVE_FIELD_NUMBER: _ClassVar[int]
    ACTIVE_ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    LATEST_STH_FIELD_NUMBER: _ClassVar[int]
    alive: bool
    active_round_id: int
    latest_sth: _transparency_pb2.SignedTreeHead
    def __init__(self, alive: _Optional[bool] = ..., active_round_id: _Optional[int] = ..., latest_sth: _Optional[_Union[_transparency_pb2.SignedTreeHead, _Mapping]] = ...) -> None: ...

class RequestLeaseRequest(_message.Message):
    __slots__ = ("lease_request",)
    LEASE_REQUEST_FIELD_NUMBER: _ClassVar[int]
    lease_request: LeaseRequest
    def __init__(self, lease_request: _Optional[_Union[LeaseRequest, _Mapping]] = ...) -> None: ...

class RequestLeaseResponse(_message.Message):
    __slots__ = ("lease_grant",)
    LEASE_GRANT_FIELD_NUMBER: _ClassVar[int]
    lease_grant: LeaseGrant
    def __init__(self, lease_grant: _Optional[_Union[LeaseGrant, _Mapping]] = ...) -> None: ...

class CommitLeaseRequest(_message.Message):
    __slots__ = ("commit_request",)
    COMMIT_REQUEST_FIELD_NUMBER: _ClassVar[int]
    commit_request: CommitRequest
    def __init__(self, commit_request: _Optional[_Union[CommitRequest, _Mapping]] = ...) -> None: ...

class CommitLeaseResponse(_message.Message):
    __slots__ = ("commit_ack",)
    COMMIT_ACK_FIELD_NUMBER: _ClassVar[int]
    commit_ack: CommitAck
    def __init__(self, commit_ack: _Optional[_Union[CommitAck, _Mapping]] = ...) -> None: ...

class ReportFaultRequest(_message.Message):
    __slots__ = ("fault_report",)
    FAULT_REPORT_FIELD_NUMBER: _ClassVar[int]
    fault_report: FaultReport
    def __init__(self, fault_report: _Optional[_Union[FaultReport, _Mapping]] = ...) -> None: ...

class ReportFaultResponse(_message.Message):
    __slots__ = ("ack",)
    ACK_FIELD_NUMBER: _ClassVar[int]
    ack: FaultReportAck
    def __init__(self, ack: _Optional[_Union[FaultReportAck, _Mapping]] = ...) -> None: ...
