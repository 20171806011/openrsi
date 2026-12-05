"""Evaluator for b1-theory-error-bound-lean: zero-Mathlib Lean 4.36.0 proof verification."""

from __future__ import annotations

from openrsi_verifier.lean4 import get_pinned_spec_sha256, verify_lean_submission
from openrsi_verifier.models import (
    SubmissionEnvelope,
    TaskApiSignature,
    TaskBudget,
    TaskContext,
    TaskMetricsSpec,
    TaskSpec,
    VerificationResult,
)
from openrsi_verifier.tasks.base import TaskEvaluator


class B1TheoryErrorBoundLeanEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b1-theory-error-bound-lean",
        bottleneck_id="B1",
        title="Formal Lean 4 Proof: S^3 Polytope Variance Bound (Zero-Mathlib)",
        title_zh="Lean 4 形式化证明：S^3 多面体方差上界（零 Mathlib）",
        description=(
            "Submit a zero-Mathlib Lean v4.36.0 Submission.lean proving "
            "OpenRSI.B1Theory.target_prop against the SHA-256 locked Spec.lean."
        ),
        description_zh=(
            "提交零 Mathlib 依赖的 Lean v4.36.0 证明文件 Submission.lean，"
            "基于 SHA-256 锁定的 Spec.lean 证明 OpenRSI.B1Theory.target_prop。"
        ),
        track="track_a_lean",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=150.0, memory_mb=512, max_k=256),
        api_signature=TaskApiSignature(
            functions=["OpenRSI.B1Theory.Solution.main_theorem"],
            entrypoint_module="Submission.lean",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="certified_variance",
            direction="min",
            pass_threshold=0.25,
            sota_value=None,
        ),
        spec_sha256=get_pinned_spec_sha256(),
        companion_task_id="b1-theory-error-bound",
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        res = verify_lean_submission(
            envelope.code,
            timeout_s=self.spec.budget.time_limit_s * ctx.timeout_scale,
        )
        return self.make_result(
            envelope,
            ctx,
            passed=res.passed,
            failure_code=res.failure_code,
            primary_score=0.25 if res.passed else 1.0,
            metrics={
                "axiom_count": len(res.axioms_used),
                "zero_sorry": res.passed,
            },
            budget_report={
                "k": 256,
                "runtime_ms": res.runtime_ms,
            },
            diagnostics=res.diagnostics,
            counterexample=(
                None
                if res.passed
                else {"failure_code": res.failure_code, "detail": res.diagnostics[:400]}
            ),
            spec_sha256=res.spec_sha256,
        )
