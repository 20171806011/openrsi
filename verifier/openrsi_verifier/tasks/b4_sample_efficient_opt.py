"""Evaluator for b4-sample-efficient-opt: ill-conditioned optimization in <=80 grad_oracle calls."""

from __future__ import annotations

import math
from typing import Any

import numpy as np

from openrsi_verifier.ipc import OracleMarker, SandboxSession
from openrsi_verifier.models import (
    OracleTrace,
    SubmissionEnvelope,
    TaskApiSignature,
    TaskBudget,
    TaskContext,
    TaskMetricsSpec,
    TaskSpec,
    VerificationResult,
)
from openrsi_verifier.sandbox import SandboxError
from openrsi_verifier.seeds import seed_to_rng
from openrsi_verifier.tasks.base import TaskEvaluator, compute_spec_sha256

_PARAMS = {
    "task_id": "b4-sample-efficient-opt",
    "dim": 32,
    "kappa": 1000.0,
    "max_calls": 80,
    "rel_gap_max": 1e-4,
}


def _generate_opt_problem(seed_bytes: bytes, dim: int = 32) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    rng = seed_to_rng(seed_bytes)
    u_mat, _ = np.linalg.qr(rng.standard_normal((dim, dim)))
    eigs = np.geomspace(1.0, 1000.0, dim)
    q_mat = (u_mat * eigs) @ u_mat.T
    q_mat = 0.5 * (q_mat + q_mat.T)
    x_star = rng.standard_normal(dim)
    x0 = x_star + 3.0 * rng.standard_normal(dim)
    return q_mat, x_star, x0


def _eval_obj(q_mat: np.ndarray, x_star: np.ndarray, x: np.ndarray) -> tuple[float, np.ndarray]:
    with np.errstate(over="ignore", invalid="ignore"):
        d = x - x_star
        qd = q_mat @ d
        f_val = 0.5 * float(d @ qd) + 0.25 * float(np.sum(1.0 - np.cos(2.0 * d)))
        grad = qd + 0.5 * np.sin(2.0 * d)
    return f_val, grad


class B4SampleEfficientOptEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b4-sample-efficient-opt",
        bottleneck_id="B4",
        title="Sample-Efficient Ill-Conditioned Optimization (<= 80 grad_oracle calls)",
        title_zh="高条件数病态目标函数样本高效优化 (<= 80 次 grad_oracle 调用)",
        description=(
            "Minimize a 32-D non-convex cosine-perturbed quadratic (kappa=1000) to relative gap "
            "<= 1e-4 using strictly <= 80 host-owned grad_oracle calls."
        ),
        description_zh=(
            "在严格不超过 80 次宿主 grad_oracle 调用内，将条件数为 1000 的 32 维非凸目标函数"
            "优化至相对最优间隙 <= 1e-4。"
        ),
        track="track_b_python",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=30.0, memory_mb=512, max_calls=80),
        api_signature=TaskApiSignature(
            functions=["optimize"],
            entrypoint_module="submission",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="worst_rel_gap",
            direction="min",
            pass_threshold=1e-4,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id=None,
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        suites = [("public", ctx.public_seed), ("anti_cheat", ctx.anti_cheat_seed)]
        dim = 32
        max_calls = 80
        timeout_s = self.spec.budget.time_limit_s * ctx.timeout_scale

        gaps: dict[str, float] = {}
        calls_used_max = 0
        total_runtime_ms = 0.0
        peak_rss = 0

        for name, seed_bytes in suites:
            q_mat, x_star, x0 = _generate_opt_problem(seed_bytes, dim=dim)
            f0, _ = _eval_obj(q_mat, x_star, x0)

            def _grad_oracle(
                x_in: Any,
                _q: np.ndarray = q_mat,
                _xs: np.ndarray = x_star,
            ) -> tuple[float, list[float]]:
                arr = np.asarray(x_in, dtype=np.float64)
                if arr.shape != (dim,) or not np.all(np.isfinite(arr)):
                    raise ValueError(f"grad_oracle expects finite vector of shape ({dim},)")
                f_v, g_v = _eval_obj(_q, _xs, arr)
                if not math.isfinite(f_v) or not np.all(np.isfinite(g_v)):
                    raise ValueError("grad_oracle overflowed to non-finite objective/gradient")
                return float(f_v), g_v.tolist()

            trace = OracleTrace(oracle_name="grad_oracle", max_calls=max_calls)
            try:
                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                    oracles={"grad_oracle": (_grad_oracle, trace)},
                ) as sess:
                    x_final = sess.call(
                        "optimize",
                        dim,
                        x0.astype(np.float64),
                        OracleMarker("grad_oracle"),
                        max_calls,
                    )
                assert sess.stats is not None
                total_runtime_ms += sess.stats.runtime_ms
                peak_rss = max(peak_rss, sess.stats.peak_rss_bytes)
                calls_used_max = max(calls_used_max, trace.calls_used)
            except SandboxError as exc:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code=exc.failure_code,
                    primary_score=1.0,
                    metrics={},
                    budget_report={
                        "calls": max(calls_used_max, trace.calls_used),
                        "runtime_ms": total_runtime_ms,
                    },
                    diagnostics=f"{name} suite error: {exc.message}",
                    counterexample={"suite": name, "error": exc.message},
                )

            if isinstance(x_final, (list, tuple)) and any(isinstance(v, bool) for v in x_final):
                x_arr = np.empty(0)
            else:
                try:
                    raw_arr = np.asarray(x_final)
                    if raw_arr.dtype == np.bool_:
                        x_arr = np.empty(0)
                    else:
                        x_arr = np.asarray(raw_arr, dtype=np.float64)
                except Exception:
                    x_arr = np.empty(0)
            if x_arr.shape != (dim,) or not np.all(np.isfinite(x_arr)):
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code="SCHEMA_INVALID",
                    primary_score=1.0,
                    metrics={},
                    budget_report={"calls": calls_used_max, "runtime_ms": total_runtime_ms},
                    diagnostics=f"optimize returned invalid array; expected finite shape ({dim},)",
                )

            f_final, _ = _eval_obj(q_mat, x_star, x_arr)
            if math.isfinite(f_final):
                rel_gap = float(f_final / max(f0, 1e-12))
                if not math.isfinite(rel_gap):
                    rel_gap = 1e30
            else:
                rel_gap = 1e30
            gaps[name] = rel_gap

        pub_gap = gaps["public"]
        ac_gap = gaps["anti_cheat"]
        passed = pub_gap <= 1e-4 and ac_gap <= 1e-4
        failure_code: Any = "NONE"
        counterexample: dict[str, Any] | None = None
        if not passed:
            failure_code = (
                "ANTI_CHEAT_FAIL"
                if (pub_gap <= 1e-4 and not (ac_gap <= 1e-4))
                else "ACCURACY_BELOW_THRESHOLD"
            )
            counterexample = {
                "public_rel_gap": pub_gap,
                "anticheat_rel_gap": ac_gap,
                "calls_used": calls_used_max,
            }

        return self.make_result(
            envelope,
            ctx,
            passed=passed,
            failure_code=failure_code,
            primary_score=max(pub_gap, ac_gap),
            metrics={
                "rel_gap_public": pub_gap,
                "rel_gap_anticheat": ac_gap,
                "calls_used": calls_used_max,
            },
            budget_report={
                "calls": calls_used_max,
                "runtime_ms": total_runtime_ms,
                "peak_rss_bytes": peak_rss,
            },
            diagnostics=(
                f"public_rel_gap={pub_gap:.3e}, anti_cheat_rel_gap={ac_gap:.3e}, "
                f"max_calls={calls_used_max}/{max_calls}"
            ),
            counterexample=counterexample,
        )
