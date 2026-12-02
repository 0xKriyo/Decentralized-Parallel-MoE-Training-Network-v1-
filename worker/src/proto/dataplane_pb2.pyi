from . import control_pb2 as _control_pb2
from . import transparency_pb2 as _transparency_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class PipelineFrameDirection(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PIPELINE_FRAME_DIRECTION_UNSPECIFIED: _ClassVar[PipelineFrameDirection]
    PIPELINE_FRAME_DIRECTION_FORWARD: _ClassVar[PipelineFrameDirection]
    PIPELINE_FRAME_DIRECTION_BACKWARD: _ClassVar[PipelineFrameDirection]

class AuditOutcome(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    AUDIT_OUTCOME_UNSPECIFIED: _ClassVar[AuditOutcome]
    AUDIT_OUTCOME_PASS: _ClassVar[AuditOutcome]
    AUDIT_OUTCOME_CHEAT_DETECTED: _ClassVar[AuditOutcome]
    AUDIT_OUTCOME_INCONCLUSIVE_DRIFT: _ClassVar[AuditOutcome]
PIPELINE_FRAME_DIRECTION_UNSPECIFIED: PipelineFrameDirection
PIPELINE_FRAME_DIRECTION_FORWARD: PipelineFrameDirection
PIPELINE_FRAME_DIRECTION_BACKWARD: PipelineFrameDirection
AUDIT_OUTCOME_UNSPECIFIED: AuditOutcome
AUDIT_OUTCOME_PASS: AuditOutcome
AUDIT_OUTCOME_CHEAT_DETECTED: AuditOutcome
AUDIT_OUTCOME_INCONCLUSIVE_DRIFT: AuditOutcome

class SparseStepCommitment(_message.Message):
    __slots__ = ("step_index", "param_shard_sha256", "rng_state_sha256", "combined_hash")
    STEP_INDEX_FIELD_NUMBER: _ClassVar[int]
    PARAM_SHARD_SHA256_FIELD_NUMBER: _ClassVar[int]
    RNG_STATE_SHA256_FIELD_NUMBER: _ClassVar[int]
    COMBINED_HASH_FIELD_NUMBER: _ClassVar[int]
    step_index: int
    param_shard_sha256: bytes
    rng_state_sha256: bytes
    combined_hash: bytes
    def __init__(self, step_index: _Optional[int] = ..., param_shard_sha256: _Optional[bytes] = ..., rng_state_sha256: _Optional[bytes] = ..., combined_hash: _Optional[bytes] = ...) -> None: ...

class SparseLoCoChunk(_message.Message):
    __slots__ = ("tensor_name", "total_elements", "topk_count", "indices_bytes", "quantized_2bit_values", "scale_factor", "zero_point")
    TENSOR_NAME_FIELD_NUMBER: _ClassVar[int]
    TOTAL_ELEMENTS_FIELD_NUMBER: _ClassVar[int]
    TOPK_COUNT_FIELD_NUMBER: _ClassVar[int]
    INDICES_BYTES_FIELD_NUMBER: _ClassVar[int]
    QUANTIZED_2BIT_VALUES_FIELD_NUMBER: _ClassVar[int]
    SCALE_FACTOR_FIELD_NUMBER: _ClassVar[int]
    ZERO_POINT_FIELD_NUMBER: _ClassVar[int]
    tensor_name: str
    total_elements: int
    topk_count: int
    indices_bytes: bytes
    quantized_2bit_values: bytes
    scale_factor: float
    zero_point: float
    def __init__(self, tensor_name: _Optional[str] = ..., total_elements: _Optional[int] = ..., topk_count: _Optional[int] = ..., indices_bytes: _Optional[bytes] = ..., quantized_2bit_values: _Optional[bytes] = ..., scale_factor: _Optional[float] = ..., zero_point: _Optional[float] = ...) -> None: ...

class AckedShardManifestEntry(_message.Message):
    __slots__ = ("shard_id", "fencing_token", "tokens_processed", "coordinator_sig")
    SHARD_ID_FIELD_NUMBER: _ClassVar[int]
    FENCING_TOKEN_FIELD_NUMBER: _ClassVar[int]
    TOKENS_PROCESSED_FIELD_NUMBER: _ClassVar[int]
    COORDINATOR_SIG_FIELD_NUMBER: _ClassVar[int]
    shard_id: str
    fencing_token: int
    tokens_processed: int
    coordinator_sig: bytes
    def __init__(self, shard_id: _Optional[str] = ..., fencing_token: _Optional[int] = ..., tokens_processed: _Optional[int] = ..., coordinator_sig: _Optional[bytes] = ...) -> None: ...

class SparseLoCoEnvelope(_message.Message):
    __slots__ = ("round_id", "expert_group_id", "sender_peer_id", "sender_pub_key", "total_tokens_processed", "inner_steps", "compressed_deltas", "acked_manifest", "sparse_step_hashes", "latest_sth", "base_checkpoint_blake3", "created_unix_ms", "sender_sig")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    EXPERT_GROUP_ID_FIELD_NUMBER: _ClassVar[int]
    SENDER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    SENDER_PUB_KEY_FIELD_NUMBER: _ClassVar[int]
    TOTAL_TOKENS_PROCESSED_FIELD_NUMBER: _ClassVar[int]
    INNER_STEPS_FIELD_NUMBER: _ClassVar[int]
    COMPRESSED_DELTAS_FIELD_NUMBER: _ClassVar[int]
    ACKED_MANIFEST_FIELD_NUMBER: _ClassVar[int]
    SPARSE_STEP_HASHES_FIELD_NUMBER: _ClassVar[int]
    LATEST_STH_FIELD_NUMBER: _ClassVar[int]
    BASE_CHECKPOINT_BLAKE3_FIELD_NUMBER: _ClassVar[int]
    CREATED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    SENDER_SIG_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    expert_group_id: int
    sender_peer_id: str
    sender_pub_key: bytes
    total_tokens_processed: int
    inner_steps: int
    compressed_deltas: _containers.RepeatedCompositeFieldContainer[SparseLoCoChunk]
    acked_manifest: _containers.RepeatedCompositeFieldContainer[AckedShardManifestEntry]
    sparse_step_hashes: _containers.RepeatedCompositeFieldContainer[SparseStepCommitment]
    latest_sth: _transparency_pb2.SignedTreeHead
    base_checkpoint_blake3: str
    created_unix_ms: int
    sender_sig: bytes
    def __init__(self, round_id: _Optional[int] = ..., expert_group_id: _Optional[int] = ..., sender_peer_id: _Optional[str] = ..., sender_pub_key: _Optional[bytes] = ..., total_tokens_processed: _Optional[int] = ..., inner_steps: _Optional[int] = ..., compressed_deltas: _Optional[_Iterable[_Union[SparseLoCoChunk, _Mapping]]] = ..., acked_manifest: _Optional[_Iterable[_Union[AckedShardManifestEntry, _Mapping]]] = ..., sparse_step_hashes: _Optional[_Iterable[_Union[SparseStepCommitment, _Mapping]]] = ..., latest_sth: _Optional[_Union[_transparency_pb2.SignedTreeHead, _Mapping]] = ..., base_checkpoint_blake3: _Optional[str] = ..., created_unix_ms: _Optional[int] = ..., sender_sig: _Optional[bytes] = ...) -> None: ...

class PipelineFrame(_message.Message):
    __slots__ = ("round_id", "pipeline_id", "micro_batch_id", "src_stage", "dst_stage", "direction", "compression_mode", "original_shape", "dtype", "compressed_rank", "prf_seed_nonce", "payload", "blake3_checksum", "abort_signal")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PIPELINE_ID_FIELD_NUMBER: _ClassVar[int]
    MICRO_BATCH_ID_FIELD_NUMBER: _ClassVar[int]
    SRC_STAGE_FIELD_NUMBER: _ClassVar[int]
    DST_STAGE_FIELD_NUMBER: _ClassVar[int]
    DIRECTION_FIELD_NUMBER: _ClassVar[int]
    COMPRESSION_MODE_FIELD_NUMBER: _ClassVar[int]
    ORIGINAL_SHAPE_FIELD_NUMBER: _ClassVar[int]
    DTYPE_FIELD_NUMBER: _ClassVar[int]
    COMPRESSED_RANK_FIELD_NUMBER: _ClassVar[int]
    PRF_SEED_NONCE_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    BLAKE3_CHECKSUM_FIELD_NUMBER: _ClassVar[int]
    ABORT_SIGNAL_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    pipeline_id: int
    micro_batch_id: int
    src_stage: int
    dst_stage: int
    direction: PipelineFrameDirection
    compression_mode: _control_pb2.PipelineCompressionMode
    original_shape: _containers.RepeatedScalarFieldContainer[int]
    dtype: str
    compressed_rank: int
    prf_seed_nonce: int
    payload: bytes
    blake3_checksum: bytes
    abort_signal: bool
    def __init__(self, round_id: _Optional[int] = ..., pipeline_id: _Optional[int] = ..., micro_batch_id: _Optional[int] = ..., src_stage: _Optional[int] = ..., dst_stage: _Optional[int] = ..., direction: _Optional[_Union[PipelineFrameDirection, str]] = ..., compression_mode: _Optional[_Union[_control_pb2.PipelineCompressionMode, str]] = ..., original_shape: _Optional[_Iterable[int]] = ..., dtype: _Optional[str] = ..., compressed_rank: _Optional[int] = ..., prf_seed_nonce: _Optional[int] = ..., payload: _Optional[bytes] = ..., blake3_checksum: _Optional[bytes] = ..., abort_signal: _Optional[bool] = ...) -> None: ...

class PipelineAck(_message.Message):
    __slots__ = ("accepted", "micro_batch_id")
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    MICRO_BATCH_ID_FIELD_NUMBER: _ClassVar[int]
    accepted: bool
    micro_batch_id: int
    def __init__(self, accepted: _Optional[bool] = ..., micro_batch_id: _Optional[int] = ...) -> None: ...

class TOPLOCProof(_message.Message):
    __slots__ = ("round_id", "worker_peer_id", "worker_pub_key", "task_id", "chunk_index", "token_count", "topk_indices", "poly_coefficients", "model_checkpoint_blake3", "gpu_arch", "worker_sig")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    WORKER_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    WORKER_PUB_KEY_FIELD_NUMBER: _ClassVar[int]
    TASK_ID_FIELD_NUMBER: _ClassVar[int]
    CHUNK_INDEX_FIELD_NUMBER: _ClassVar[int]
    TOKEN_COUNT_FIELD_NUMBER: _ClassVar[int]
    TOPK_INDICES_FIELD_NUMBER: _ClassVar[int]
    POLY_COEFFICIENTS_FIELD_NUMBER: _ClassVar[int]
    MODEL_CHECKPOINT_BLAKE3_FIELD_NUMBER: _ClassVar[int]
    GPU_ARCH_FIELD_NUMBER: _ClassVar[int]
    WORKER_SIG_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    worker_peer_id: str
    worker_pub_key: bytes
    task_id: str
    chunk_index: int
    token_count: int
    topk_indices: _containers.RepeatedScalarFieldContainer[int]
    poly_coefficients: _containers.RepeatedScalarFieldContainer[bytes]
    model_checkpoint_blake3: str
    gpu_arch: str
    worker_sig: bytes
    def __init__(self, round_id: _Optional[int] = ..., worker_peer_id: _Optional[str] = ..., worker_pub_key: _Optional[bytes] = ..., task_id: _Optional[str] = ..., chunk_index: _Optional[int] = ..., token_count: _Optional[int] = ..., topk_indices: _Optional[_Iterable[int]] = ..., poly_coefficients: _Optional[_Iterable[bytes]] = ..., model_checkpoint_blake3: _Optional[str] = ..., gpu_arch: _Optional[str] = ..., worker_sig: _Optional[bytes] = ...) -> None: ...

class TOPLOCProofAck(_message.Message):
    __slots__ = ("accepted", "selected_for_spot_check")
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    SELECTED_FOR_SPOT_CHECK_FIELD_NUMBER: _ClassVar[int]
    accepted: bool
    selected_for_spot_check: bool
    def __init__(self, accepted: _Optional[bool] = ..., selected_for_spot_check: _Optional[bool] = ...) -> None: ...

class ReplayAuditChallenge(_message.Message):
    __slots__ = ("challenge_id", "round_id", "target_peer_id", "auditor_peer_id", "base_checkpoint_blake3", "segment_start_step", "segment_end_step", "shard_manifest", "claimed_commitments", "drand_selection_proof", "issued_unix_ms", "coordinator_sig")
    CHALLENGE_ID_FIELD_NUMBER: _ClassVar[int]
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    AUDITOR_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    BASE_CHECKPOINT_BLAKE3_FIELD_NUMBER: _ClassVar[int]
    SEGMENT_START_STEP_FIELD_NUMBER: _ClassVar[int]
    SEGMENT_END_STEP_FIELD_NUMBER: _ClassVar[int]
    SHARD_MANIFEST_FIELD_NUMBER: _ClassVar[int]
    CLAIMED_COMMITMENTS_FIELD_NUMBER: _ClassVar[int]
    DRAND_SELECTION_PROOF_FIELD_NUMBER: _ClassVar[int]
    ISSUED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    COORDINATOR_SIG_FIELD_NUMBER: _ClassVar[int]
    challenge_id: str
    round_id: int
    target_peer_id: str
    auditor_peer_id: str
    base_checkpoint_blake3: str
    segment_start_step: int
    segment_end_step: int
    shard_manifest: _containers.RepeatedCompositeFieldContainer[AckedShardManifestEntry]
    claimed_commitments: _containers.RepeatedCompositeFieldContainer[SparseStepCommitment]
    drand_selection_proof: bytes
    issued_unix_ms: int
    coordinator_sig: bytes
    def __init__(self, challenge_id: _Optional[str] = ..., round_id: _Optional[int] = ..., target_peer_id: _Optional[str] = ..., auditor_peer_id: _Optional[str] = ..., base_checkpoint_blake3: _Optional[str] = ..., segment_start_step: _Optional[int] = ..., segment_end_step: _Optional[int] = ..., shard_manifest: _Optional[_Iterable[_Union[AckedShardManifestEntry, _Mapping]]] = ..., claimed_commitments: _Optional[_Iterable[_Union[SparseStepCommitment, _Mapping]]] = ..., drand_selection_proof: _Optional[bytes] = ..., issued_unix_ms: _Optional[int] = ..., coordinator_sig: _Optional[bytes] = ...) -> None: ...

class ReplayAuditVerdict(_message.Message):
    __slots__ = ("challenge_id", "round_id", "target_peer_id", "auditor_peer_id", "auditor_pub_key", "outcome", "divergent_step_index", "expected_step_hash", "observed_step_hash", "max_ulp_delta", "max_abs_delta", "auditor_gpu_arch", "verified_unix_ms", "auditor_sig")
    CHALLENGE_ID_FIELD_NUMBER: _ClassVar[int]
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    TARGET_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    AUDITOR_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    AUDITOR_PUB_KEY_FIELD_NUMBER: _ClassVar[int]
    OUTCOME_FIELD_NUMBER: _ClassVar[int]
    DIVERGENT_STEP_INDEX_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_STEP_HASH_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_STEP_HASH_FIELD_NUMBER: _ClassVar[int]
    MAX_ULP_DELTA_FIELD_NUMBER: _ClassVar[int]
    MAX_ABS_DELTA_FIELD_NUMBER: _ClassVar[int]
    AUDITOR_GPU_ARCH_FIELD_NUMBER: _ClassVar[int]
    VERIFIED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    AUDITOR_SIG_FIELD_NUMBER: _ClassVar[int]
    challenge_id: str
    round_id: int
    target_peer_id: str
    auditor_peer_id: str
    auditor_pub_key: bytes
    outcome: AuditOutcome
    divergent_step_index: int
    expected_step_hash: bytes
    observed_step_hash: bytes
    max_ulp_delta: float
    max_abs_delta: float
    auditor_gpu_arch: str
    verified_unix_ms: int
    auditor_sig: bytes
    def __init__(self, challenge_id: _Optional[str] = ..., round_id: _Optional[int] = ..., target_peer_id: _Optional[str] = ..., auditor_peer_id: _Optional[str] = ..., auditor_pub_key: _Optional[bytes] = ..., outcome: _Optional[_Union[AuditOutcome, str]] = ..., divergent_step_index: _Optional[int] = ..., expected_step_hash: _Optional[bytes] = ..., observed_step_hash: _Optional[bytes] = ..., max_ulp_delta: _Optional[float] = ..., max_abs_delta: _Optional[float] = ..., auditor_gpu_arch: _Optional[str] = ..., verified_unix_ms: _Optional[int] = ..., auditor_sig: _Optional[bytes] = ...) -> None: ...

class ReplayAuditVerdictAck(_message.Message):
    __slots__ = ("accepted", "target_evicted", "log_leaf_index", "latest_sth")
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    TARGET_EVICTED_FIELD_NUMBER: _ClassVar[int]
    LOG_LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    LATEST_STH_FIELD_NUMBER: _ClassVar[int]
    accepted: bool
    target_evicted: bool
    log_leaf_index: int
    latest_sth: _transparency_pb2.SignedTreeHead
    def __init__(self, accepted: _Optional[bool] = ..., target_evicted: _Optional[bool] = ..., log_leaf_index: _Optional[int] = ..., latest_sth: _Optional[_Union[_transparency_pb2.SignedTreeHead, _Mapping]] = ...) -> None: ...

class PutCheckpointRequest(_message.Message):
    __slots__ = ("local_path", "round_id")
    LOCAL_PATH_FIELD_NUMBER: _ClassVar[int]
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    local_path: str
    round_id: int
    def __init__(self, local_path: _Optional[str] = ..., round_id: _Optional[int] = ...) -> None: ...

class PutCheckpointResponse(_message.Message):
    __slots__ = ("blake3_root", "total_bytes")
    BLAKE3_ROOT_FIELD_NUMBER: _ClassVar[int]
    TOTAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    blake3_root: str
    total_bytes: int
    def __init__(self, blake3_root: _Optional[str] = ..., total_bytes: _Optional[int] = ...) -> None: ...

class SwarmCheckpointRequest(_message.Message):
    __slots__ = ("blake3_root", "peer_iroh_ids", "output_path")
    BLAKE3_ROOT_FIELD_NUMBER: _ClassVar[int]
    PEER_IROH_IDS_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_PATH_FIELD_NUMBER: _ClassVar[int]
    blake3_root: str
    peer_iroh_ids: _containers.RepeatedScalarFieldContainer[str]
    output_path: str
    def __init__(self, blake3_root: _Optional[str] = ..., peer_iroh_ids: _Optional[_Iterable[str]] = ..., output_path: _Optional[str] = ...) -> None: ...

class SwarmCheckpointResponse(_message.Message):
    __slots__ = ("verified", "total_bytes", "output_path")
    VERIFIED_FIELD_NUMBER: _ClassVar[int]
    TOTAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_PATH_FIELD_NUMBER: _ClassVar[int]
    verified: bool
    total_bytes: int
    output_path: str
    def __init__(self, verified: _Optional[bool] = ..., total_bytes: _Optional[int] = ..., output_path: _Optional[str] = ...) -> None: ...

class SendPipelineTensorRequest(_message.Message):
    __slots__ = ("frame",)
    FRAME_FIELD_NUMBER: _ClassVar[int]
    frame: PipelineFrame
    def __init__(self, frame: _Optional[_Union[PipelineFrame, _Mapping]] = ...) -> None: ...

class SendPipelineTensorResponse(_message.Message):
    __slots__ = ("ack",)
    ACK_FIELD_NUMBER: _ClassVar[int]
    ack: PipelineAck
    def __init__(self, ack: _Optional[_Union[PipelineAck, _Mapping]] = ...) -> None: ...

class RecvPipelineTensorRequest(_message.Message):
    __slots__ = ("round_id", "pipeline_id", "local_stage")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    PIPELINE_ID_FIELD_NUMBER: _ClassVar[int]
    LOCAL_STAGE_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    pipeline_id: int
    local_stage: int
    def __init__(self, round_id: _Optional[int] = ..., pipeline_id: _Optional[int] = ..., local_stage: _Optional[int] = ...) -> None: ...

class RecvPipelineTensorResponse(_message.Message):
    __slots__ = ("frame",)
    FRAME_FIELD_NUMBER: _ClassVar[int]
    frame: PipelineFrame
    def __init__(self, frame: _Optional[_Union[PipelineFrame, _Mapping]] = ...) -> None: ...

class GossipDeltaRequest(_message.Message):
    __slots__ = ("envelope",)
    ENVELOPE_FIELD_NUMBER: _ClassVar[int]
    envelope: SparseLoCoEnvelope
    def __init__(self, envelope: _Optional[_Union[SparseLoCoEnvelope, _Mapping]] = ...) -> None: ...

class GossipDeltaResponse(_message.Message):
    __slots__ = ("published", "peers_contacted")
    PUBLISHED_FIELD_NUMBER: _ClassVar[int]
    PEERS_CONTACTED_FIELD_NUMBER: _ClassVar[int]
    published: bool
    peers_contacted: int
    def __init__(self, published: _Optional[bool] = ..., peers_contacted: _Optional[int] = ...) -> None: ...

class SubscribeDeltasRequest(_message.Message):
    __slots__ = ("round_id", "expert_group_id")
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    EXPERT_GROUP_ID_FIELD_NUMBER: _ClassVar[int]
    round_id: int
    expert_group_id: int
    def __init__(self, round_id: _Optional[int] = ..., expert_group_id: _Optional[int] = ...) -> None: ...

class SubscribeDeltasResponse(_message.Message):
    __slots__ = ("envelope",)
    ENVELOPE_FIELD_NUMBER: _ClassVar[int]
    envelope: SparseLoCoEnvelope
    def __init__(self, envelope: _Optional[_Union[SparseLoCoEnvelope, _Mapping]] = ...) -> None: ...

class SubscribeEquivocationAlertsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class SubscribeEquivocationAlertsResponse(_message.Message):
    __slots__ = ("proof",)
    PROOF_FIELD_NUMBER: _ClassVar[int]
    proof: _transparency_pb2.EquivocationProof
    def __init__(self, proof: _Optional[_Union[_transparency_pb2.EquivocationProof, _Mapping]] = ...) -> None: ...

class SubmitTOPLOCProofRequest(_message.Message):
    __slots__ = ("proof",)
    PROOF_FIELD_NUMBER: _ClassVar[int]
    proof: TOPLOCProof
    def __init__(self, proof: _Optional[_Union[TOPLOCProof, _Mapping]] = ...) -> None: ...

class SubmitTOPLOCProofResponse(_message.Message):
    __slots__ = ("ack",)
    ACK_FIELD_NUMBER: _ClassVar[int]
    ack: TOPLOCProofAck
    def __init__(self, ack: _Optional[_Union[TOPLOCProofAck, _Mapping]] = ...) -> None: ...

class PollAuditChallengesRequest(_message.Message):
    __slots__ = ("auditor_peer_id", "round_id")
    AUDITOR_PEER_ID_FIELD_NUMBER: _ClassVar[int]
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    auditor_peer_id: str
    round_id: int
    def __init__(self, auditor_peer_id: _Optional[str] = ..., round_id: _Optional[int] = ...) -> None: ...

class PollAuditChallengesResponse(_message.Message):
    __slots__ = ("challenges",)
    CHALLENGES_FIELD_NUMBER: _ClassVar[int]
    challenges: _containers.RepeatedCompositeFieldContainer[ReplayAuditChallenge]
    def __init__(self, challenges: _Optional[_Iterable[_Union[ReplayAuditChallenge, _Mapping]]] = ...) -> None: ...

class SubmitReplayAuditVerdictRequest(_message.Message):
    __slots__ = ("verdict",)
    VERDICT_FIELD_NUMBER: _ClassVar[int]
    verdict: ReplayAuditVerdict
    def __init__(self, verdict: _Optional[_Union[ReplayAuditVerdict, _Mapping]] = ...) -> None: ...

class SubmitReplayAuditVerdictResponse(_message.Message):
    __slots__ = ("ack",)
    ACK_FIELD_NUMBER: _ClassVar[int]
    ack: ReplayAuditVerdictAck
    def __init__(self, ack: _Optional[_Union[ReplayAuditVerdictAck, _Mapping]] = ...) -> None: ...
