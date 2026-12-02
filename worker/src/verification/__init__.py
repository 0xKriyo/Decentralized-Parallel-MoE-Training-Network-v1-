"""Layered Verification Plane: Multi-Krum/Trimmed Mean outer clipping,
Tier 3 TOPLOC 1% spot-checking, and Tier 1/2 2% replay auditing with single-step bisection.
"""

from .krum import (
    ByzantineMergeReport,
    ByzantineOuterMerger,
    MultiKrumSelection,
    coordinate_wise_trimmed_mean,
    flatten_delta_dict,
    multi_krum_select,
)
from .replay import (
    AuditAssignment,
    DriftMetrics,
    PeerAuditProfile,
    RecordedTrainingTrace,
    ReplayAuditor,
    canonical_audit_verdict_payload,
    compare_parameter_states,
    ieee754_float32_ulp_distance,
    record_worker_segment,
    select_replay_audits,
    sign_audit_verdict,
    verify_audit_verdict_signature,
)
from .toploc import (
    TOPLOCSpotCheckResult,
    select_toploc_spot_checks,
    verify_toploc_proof,
)

__all__ = [
    "AuditAssignment",
    "ByzantineMergeReport",
    "ByzantineOuterMerger",
    "DriftMetrics",
    "MultiKrumSelection",
    "PeerAuditProfile",
    "RecordedTrainingTrace",
    "ReplayAuditor",
    "TOPLOCSpotCheckResult",
    "canonical_audit_verdict_payload",
    "compare_parameter_states",
    "coordinate_wise_trimmed_mean",
    "flatten_delta_dict",
    "ieee754_float32_ulp_distance",
    "multi_krum_select",
    "record_worker_segment",
    "select_replay_audits",
    "select_toploc_spot_checks",
    "sign_audit_verdict",
    "verify_audit_verdict_signature",
    "verify_toploc_proof",
]
