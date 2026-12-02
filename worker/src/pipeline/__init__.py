"""Tier 2 4-stage compressed pipeline (Subspace Projection & Shared-PRF Masking),
1F1B micro-batch scheduler, fail-fast neighbor-signed FaultReports, and Tier 3 spillover.
"""

from .compression import (
    CompressionStats,
    SharedPRFMaskCompressor,
    SubspaceProjectionCompressor,
    two_circuit_anchor_sync,
)
from .stage import (
    FaultCoordinatorClient,
    LocalFaultCoordinator,
    PipelineCompressor,
    PipelineStageModule,
    StageRunResult,
    ThrottledPipelineBus,
    canonical_fault_report_payload,
    run_4stage_1f1b_pipeline,
    sign_fault_report,
)
from .tier3_spillover import (
    Tier3SpilloverResult,
    Tier3StatelessWorker,
    canonical_toploc_payload,
    compute_toploc_polynomial_fingerprint,
    verify_toploc_signature,
)

__all__ = [
    "CompressionStats",
    "FaultCoordinatorClient",
    "LocalFaultCoordinator",
    "PipelineCompressor",
    "PipelineStageModule",
    "SharedPRFMaskCompressor",
    "StageRunResult",
    "SubspaceProjectionCompressor",
    "ThrottledPipelineBus",
    "Tier3SpilloverResult",
    "Tier3StatelessWorker",
    "canonical_fault_report_payload",
    "canonical_toploc_payload",
    "compute_toploc_polynomial_fingerprint",
    "run_4stage_1f1b_pipeline",
    "sign_fault_report",
    "two_circuit_anchor_sync",
    "verify_toploc_signature",
]
