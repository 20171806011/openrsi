"""OpenRSI deterministic, cheat-resistant multi-track verification kernel."""

from openrsi_verifier.engine import verify_submission
from openrsi_verifier.models import (
    FailureCode,
    OracleTrace,
    SandboxTier,
    SourceChannel,
    SubmissionEnvelope,
    TaskApiSignature,
    TaskBudget,
    TaskContext,
    TaskMetricsSpec,
    TaskSpec,
    TrackType,
    VerificationResult,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "FailureCode",
    "OracleTrace",
    "SandboxTier",
    "SourceChannel",
    "SubmissionEnvelope",
    "TaskApiSignature",
    "TaskBudget",
    "TaskContext",
    "TaskMetricsSpec",
    "TaskSpec",
    "TrackType",
    "VerificationResult",
    "verify_submission",
]
