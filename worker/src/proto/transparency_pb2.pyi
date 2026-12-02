from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class LogEntryType(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    LOG_ENTRY_TYPE_UNSPECIFIED: _ClassVar[LogEntryType]
    LOG_ENTRY_TYPE_ROSTER_COMMITMENT: _ClassVar[LogEntryType]
    LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT: _ClassVar[LogEntryType]
    LOG_ENTRY_TYPE_FAULT_PENALTY: _ClassVar[LogEntryType]
    LOG_ENTRY_TYPE_AUDIT_EVICTION: _ClassVar[LogEntryType]
    LOG_ENTRY_TYPE_TSA_ANCHOR: _ClassVar[LogEntryType]
    LOG_ENTRY_TYPE_EQUIVOCATION_ALERT: _ClassVar[LogEntryType]
LOG_ENTRY_TYPE_UNSPECIFIED: LogEntryType
LOG_ENTRY_TYPE_ROSTER_COMMITMENT: LogEntryType
LOG_ENTRY_TYPE_LEASE_FENCE_COMMIT: LogEntryType
LOG_ENTRY_TYPE_FAULT_PENALTY: LogEntryType
LOG_ENTRY_TYPE_AUDIT_EVICTION: LogEntryType
LOG_ENTRY_TYPE_TSA_ANCHOR: LogEntryType
LOG_ENTRY_TYPE_EQUIVOCATION_ALERT: LogEntryType

class TransparencyLogEntry(_message.Message):
    __slots__ = ("leaf_index", "entry_type", "round_id", "raft_term", "timestamp_unix_ms", "payload", "leaf_hash")
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    ENTRY_TYPE_FIELD_NUMBER: _ClassVar[int]
    ROUND_ID_FIELD_NUMBER: _ClassVar[int]
    RAFT_TERM_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    LEAF_HASH_FIELD_NUMBER: _ClassVar[int]
    leaf_index: int
    entry_type: LogEntryType
    round_id: int
    raft_term: int
    timestamp_unix_ms: int
    payload: bytes
    leaf_hash: bytes
    def __init__(self, leaf_index: _Optional[int] = ..., entry_type: _Optional[_Union[LogEntryType, str]] = ..., round_id: _Optional[int] = ..., raft_term: _Optional[int] = ..., timestamp_unix_ms: _Optional[int] = ..., payload: _Optional[bytes] = ..., leaf_hash: _Optional[bytes] = ...) -> None: ...

class SignedTreeHead(_message.Message):
    __slots__ = ("tree_size", "root_hash", "timestamp_unix_ms", "raft_term", "coordinator_pub_key", "coordinator_sig", "cluster_id")
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    ROOT_HASH_FIELD_NUMBER: _ClassVar[int]
    TIMESTAMP_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    RAFT_TERM_FIELD_NUMBER: _ClassVar[int]
    COORDINATOR_PUB_KEY_FIELD_NUMBER: _ClassVar[int]
    COORDINATOR_SIG_FIELD_NUMBER: _ClassVar[int]
    CLUSTER_ID_FIELD_NUMBER: _ClassVar[int]
    tree_size: int
    root_hash: bytes
    timestamp_unix_ms: int
    raft_term: int
    coordinator_pub_key: bytes
    coordinator_sig: bytes
    cluster_id: str
    def __init__(self, tree_size: _Optional[int] = ..., root_hash: _Optional[bytes] = ..., timestamp_unix_ms: _Optional[int] = ..., raft_term: _Optional[int] = ..., coordinator_pub_key: _Optional[bytes] = ..., coordinator_sig: _Optional[bytes] = ..., cluster_id: _Optional[str] = ...) -> None: ...

class InclusionProof(_message.Message):
    __slots__ = ("leaf_index", "tree_size", "leaf_hash", "audit_path", "sth")
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    LEAF_HASH_FIELD_NUMBER: _ClassVar[int]
    AUDIT_PATH_FIELD_NUMBER: _ClassVar[int]
    STH_FIELD_NUMBER: _ClassVar[int]
    leaf_index: int
    tree_size: int
    leaf_hash: bytes
    audit_path: _containers.RepeatedScalarFieldContainer[bytes]
    sth: SignedTreeHead
    def __init__(self, leaf_index: _Optional[int] = ..., tree_size: _Optional[int] = ..., leaf_hash: _Optional[bytes] = ..., audit_path: _Optional[_Iterable[bytes]] = ..., sth: _Optional[_Union[SignedTreeHead, _Mapping]] = ...) -> None: ...

class ConsistencyProof(_message.Message):
    __slots__ = ("first_tree_size", "second_tree_size", "proof_hashes", "first_sth", "second_sth")
    FIRST_TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    SECOND_TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PROOF_HASHES_FIELD_NUMBER: _ClassVar[int]
    FIRST_STH_FIELD_NUMBER: _ClassVar[int]
    SECOND_STH_FIELD_NUMBER: _ClassVar[int]
    first_tree_size: int
    second_tree_size: int
    proof_hashes: _containers.RepeatedScalarFieldContainer[bytes]
    first_sth: SignedTreeHead
    second_sth: SignedTreeHead
    def __init__(self, first_tree_size: _Optional[int] = ..., second_tree_size: _Optional[int] = ..., proof_hashes: _Optional[_Iterable[bytes]] = ..., first_sth: _Optional[_Union[SignedTreeHead, _Mapping]] = ..., second_sth: _Optional[_Union[SignedTreeHead, _Mapping]] = ...) -> None: ...

class EquivocationProof(_message.Message):
    __slots__ = ("first_sth", "second_sth", "reporter_pub_key", "detected_unix_ms", "reason", "failed_consistency_proof", "reporter_sig")
    FIRST_STH_FIELD_NUMBER: _ClassVar[int]
    SECOND_STH_FIELD_NUMBER: _ClassVar[int]
    REPORTER_PUB_KEY_FIELD_NUMBER: _ClassVar[int]
    DETECTED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    FAILED_CONSISTENCY_PROOF_FIELD_NUMBER: _ClassVar[int]
    REPORTER_SIG_FIELD_NUMBER: _ClassVar[int]
    first_sth: SignedTreeHead
    second_sth: SignedTreeHead
    reporter_pub_key: bytes
    detected_unix_ms: int
    reason: str
    failed_consistency_proof: ConsistencyProof
    reporter_sig: bytes
    def __init__(self, first_sth: _Optional[_Union[SignedTreeHead, _Mapping]] = ..., second_sth: _Optional[_Union[SignedTreeHead, _Mapping]] = ..., reporter_pub_key: _Optional[bytes] = ..., detected_unix_ms: _Optional[int] = ..., reason: _Optional[str] = ..., failed_consistency_proof: _Optional[_Union[ConsistencyProof, _Mapping]] = ..., reporter_sig: _Optional[bytes] = ...) -> None: ...

class TSAAnchorRecord(_message.Message):
    __slots__ = ("anchored_sth", "tsa_url", "rfc3161_token", "anchored_unix_ms")
    ANCHORED_STH_FIELD_NUMBER: _ClassVar[int]
    TSA_URL_FIELD_NUMBER: _ClassVar[int]
    RFC3161_TOKEN_FIELD_NUMBER: _ClassVar[int]
    ANCHORED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    anchored_sth: SignedTreeHead
    tsa_url: str
    rfc3161_token: bytes
    anchored_unix_ms: int
    def __init__(self, anchored_sth: _Optional[_Union[SignedTreeHead, _Mapping]] = ..., tsa_url: _Optional[str] = ..., rfc3161_token: _Optional[bytes] = ..., anchored_unix_ms: _Optional[int] = ...) -> None: ...

class GetSignedTreeHeadRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetSignedTreeHeadResponse(_message.Message):
    __slots__ = ("sth",)
    STH_FIELD_NUMBER: _ClassVar[int]
    sth: SignedTreeHead
    def __init__(self, sth: _Optional[_Union[SignedTreeHead, _Mapping]] = ...) -> None: ...

class GetInclusionProofRequest(_message.Message):
    __slots__ = ("leaf_index", "tree_size")
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    leaf_index: int
    tree_size: int
    def __init__(self, leaf_index: _Optional[int] = ..., tree_size: _Optional[int] = ...) -> None: ...

class GetInclusionProofResponse(_message.Message):
    __slots__ = ("proof",)
    PROOF_FIELD_NUMBER: _ClassVar[int]
    proof: InclusionProof
    def __init__(self, proof: _Optional[_Union[InclusionProof, _Mapping]] = ...) -> None: ...

class GetConsistencyProofRequest(_message.Message):
    __slots__ = ("first_tree_size", "second_tree_size")
    FIRST_TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    SECOND_TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    first_tree_size: int
    second_tree_size: int
    def __init__(self, first_tree_size: _Optional[int] = ..., second_tree_size: _Optional[int] = ...) -> None: ...

class GetConsistencyProofResponse(_message.Message):
    __slots__ = ("proof",)
    PROOF_FIELD_NUMBER: _ClassVar[int]
    proof: ConsistencyProof
    def __init__(self, proof: _Optional[_Union[ConsistencyProof, _Mapping]] = ...) -> None: ...

class GetLogEntryRequest(_message.Message):
    __slots__ = ("leaf_index",)
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    leaf_index: int
    def __init__(self, leaf_index: _Optional[int] = ...) -> None: ...

class GetLogEntryResponse(_message.Message):
    __slots__ = ("entry",)
    ENTRY_FIELD_NUMBER: _ClassVar[int]
    entry: TransparencyLogEntry
    def __init__(self, entry: _Optional[_Union[TransparencyLogEntry, _Mapping]] = ...) -> None: ...

class GetLatestAnchorRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetLatestAnchorResponse(_message.Message):
    __slots__ = ("anchor",)
    ANCHOR_FIELD_NUMBER: _ClassVar[int]
    anchor: TSAAnchorRecord
    def __init__(self, anchor: _Optional[_Union[TSAAnchorRecord, _Mapping]] = ...) -> None: ...

class ReportEquivocationRequest(_message.Message):
    __slots__ = ("proof",)
    PROOF_FIELD_NUMBER: _ClassVar[int]
    proof: EquivocationProof
    def __init__(self, proof: _Optional[_Union[EquivocationProof, _Mapping]] = ...) -> None: ...

class ReportEquivocationResponse(_message.Message):
    __slots__ = ("accepted", "log_leaf_index")
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    LOG_LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    accepted: bool
    log_leaf_index: int
    def __init__(self, accepted: _Optional[bool] = ..., log_leaf_index: _Optional[int] = ...) -> None: ...
