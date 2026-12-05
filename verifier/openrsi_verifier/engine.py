"""Main OpenRSI verification orchestrator."""

from __future__ import annotations

import os

from openrsi_verifier.models import (
    SubmissionEnvelope,
    TaskContext,
    VerificationResult,
)
from openrsi_verifier.sandbox import detect_sandbox_tier
from openrsi_verifier.seeds import derive_seeds
from openrsi_verifier.tasks.base import sanitize_diagnostics, utc_now
from openrsi_verifier.tasks.registry import get_evaluator


def verify_submission(
    envelope: SubmissionEnvelope,
    sandbox: str = "auto",
    hmac_secret: str | None = None,
    run_nonce: bytes | None = None,
    timeout_scale: float = 1.0,
) -> VerificationResult:
    """Verify a SubmissionEnvelope deterministically and return a strict VerificationResult."""
    # Ensure deterministic BLAS environment on host too
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    os.environ.setdefault("MKL_NUM_THREADS", "1")

    tier = detect_sandbox_tier(sandbox)
    pub_seed, anti_cheat_seed, seed_commitment = derive_seeds(
        envelope.task_id,
        envelope.code_sha256,
        hmac_secret=hmac_secret,
        run_nonce=run_nonce,
    )

    try:
        evaluator = get_evaluator(envelope.task_id)
    except KeyError as exc:
        return VerificationResult(
            schema_version="openrsi.verdict.v1",
            submission_id=envelope.submission_id,
            task_id=envelope.task_id,
            track=envelope.track,
            code_sha256=envelope.code_sha256,
            spec_sha256="0" * 64,
            passed=False,
            failure_code="SCHEMA_INVALID",
            primary_score=0.0,
            metrics={},
            budget_report={"runtime_ms": 0.0},
            sandbox_tier=tier,
            seed_commitment=seed_commitment,
            sanitized_diagnostics=sanitize_diagnostics(str(exc)),
            counterexample_sanitized=None,
            verified_at=utc_now(),
        )

    ctx = TaskContext(
        sandbox_tier=tier,
        public_seed=pub_seed,
        anti_cheat_seed=anti_cheat_seed,
        seed_commitment=seed_commitment,
        hmac_secret_used=bool(hmac_secret),
        timeout_scale=timeout_scale,
    )

    if envelope.track != evaluator.spec.track:
        return evaluator.make_result(
            envelope,
            ctx,
            passed=False,
            failure_code="SCHEMA_INVALID",
            primary_score=0.0,
            metrics={},
            budget_report={"runtime_ms": 0.0},
            diagnostics=(
                f"Track mismatch for {envelope.task_id}: expected "
                f"{evaluator.spec.track!r}, got {envelope.track!r}"
            ),
        )

    try:
        result = evaluator.evaluate(envelope, ctx)
    except Exception as exc:
        return evaluator.make_result(
            envelope,
            ctx,
            passed=False,
            failure_code="INTERNAL_ERROR",
            primary_score=0.0,
            metrics={},
            budget_report={"runtime_ms": 0.0},
            diagnostics=f"Unhandled verifier exception ({type(exc).__name__}): {exc}",
        )

    return VerificationResult.model_validate(result.model_dump())
