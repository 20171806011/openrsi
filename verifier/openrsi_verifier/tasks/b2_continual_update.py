"""Evaluator for b2-continual-update: continual learning across 5 skewed subspaces."""

from __future__ import annotations

from typing import Any

import numpy as np

from openrsi_verifier.ipc import BudgetExceededError, OracleMarker, SandboxSession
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
from openrsi_verifier.seeds import seed_to_int, seed_to_rng
from openrsi_verifier.tasks.base import TaskEvaluator, compute_spec_sha256

_PARAMS = {
    "task_id": "b2-continual-update",
    "n_tasks": 5,
    "d_in": 64,
    "d_out": 4,
    "subspace_dim": 10,
    "batch_size": 64,
    "n_test": 500,
    "max_aux_bytes": 42112,
    "max_weights_bytes": 16384,
    "max_oracle_calls_per_task": 40,
    "thresholds": {"avg_accuracy_min": 0.85, "backward_forgetting_max": 0.05},
}


def _generate_continual_suite(
    seed_bytes: bytes,
    n_tasks: int = 5,
    d_in: int = 64,
    d_out: int = 4,
    n_test: int = 500,
) -> tuple[np.ndarray, list[np.ndarray], list[np.ndarray], list[tuple[np.ndarray, np.ndarray]]]:
    rng = seed_to_rng(seed_bytes)
    q_orth, _ = np.linalg.qr(rng.standard_normal((d_in, d_in)))
    u_shared = q_orth[:, :10]
    b_list: list[np.ndarray] = []
    m_list: list[np.ndarray] = []
    test_sets: list[tuple[np.ndarray, np.ndarray]] = []
    for t in range(n_tasks):
        u_t = q_orth[:, 10 + 10 * t : 10 + 10 * (t + 1)]
        b_t = 0.60 * u_t + 0.80 * u_shared
        m_t = rng.standard_normal((10, d_out))
        b_list.append(b_t)
        m_list.append(m_t)
        z_test = rng.standard_normal((n_test, 10))
        x_test = (z_test @ b_t.T + 0.05 * rng.standard_normal((n_test, d_in))).astype(np.float32)
        y_test = np.argmax(z_test @ m_t, axis=1).astype(np.int64)
        test_sets.append((x_test, y_test))
    return q_orth, b_list, m_list, test_sets


class B2ContinualUpdateEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b2-continual-update",
        bottleneck_id="B2",
        title="Continual Learning Across 5 Skewed Subspaces",
        title_zh="5 个倾斜子空间下的无遗忘持续学习",
        description=(
            "Learn 5 sequential tasks with <= 40 task_oracle calls/task and aux <= 42,112 B in "
            "isolated Process A_t, then evaluate all seen tasks in Process B_t using weights only."
        ),
        description_zh=(
            "在隔离进程 A_t 中以每任务 <= 40 次 task_oracle 调用及 aux <= 42,112 B 依次学习 5 个任务，"
            "随后在仅传入 weights 的隔离进程 B_t 中评估所有已学任务的准确率与后向遗忘。"
        ),
        track="track_b_python",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=45.0, memory_mb=512, max_bytes=42112, max_calls=40),
        api_signature=TaskApiSignature(
            functions=["init_learner", "adapt_task", "predict_task"],
            entrypoint_module="submission",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="continual_score",
            direction="max",
            pass_threshold=0.80,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id=None,
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        suites = [("public", ctx.public_seed), ("anti_cheat", ctx.anti_cheat_seed)]
        n_tasks = 5
        d_in = 64
        d_out = 4
        batch_size = 64
        max_aux_bytes = 42112
        max_weights_bytes = 16384
        max_calls = 40
        timeout_s = self.spec.budget.time_limit_s * ctx.timeout_scale

        suite_results: dict[str, dict[str, float]] = {}
        suite_passed: dict[str, bool] = {}
        max_aux_seen = 0
        max_calls_seen = 0
        total_runtime_ms = 0.0
        peak_rss = 0

        for name, seed_bytes in suites:
            _, b_list, m_list, test_sets = _generate_continual_suite(
                seed_bytes, n_tasks=n_tasks, d_in=d_in, d_out=d_out
            )
            batch_rng = seed_to_rng(seed_bytes + b":batches")
            seed_int = seed_to_int(seed_bytes)

            try:
                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                ) as sess_init:
                    init_res = sess_init.call("init_learner", d_in, d_out, seed_int)
                assert sess_init.stats is not None
                total_runtime_ms += sess_init.stats.runtime_ms
                peak_rss = max(peak_rss, sess_init.stats.peak_rss_bytes)

                if (
                    not isinstance(init_res, tuple)
                    or len(init_res) != 2
                    or not isinstance(init_res[0], (bytes, bytearray))
                    or not isinstance(init_res[1], (bytes, bytearray))
                ):
                    raise SandboxError("SCHEMA_INVALID", "init_learner must return (bytes, bytes)")
                weights = bytes(init_res[0])
                aux = bytes(init_res[1])
                max_aux_seen = max(max_aux_seen, len(aux))
                if len(aux) > max_aux_bytes or len(weights) > max_weights_bytes:
                    raise BudgetExceededError(
                        f"init_learner exceeded budget: aux={len(aux)}, weights={len(weights)}"
                    )

                acc_mat = np.zeros((n_tasks, n_tasks), dtype=np.float64)
                for t in range(n_tasks):
                    b_t = b_list[t]
                    m_t = m_list[t]

                    def _make_oracle(bt: np.ndarray = b_t, mt: np.ndarray = m_t) -> Any:
                        def _task_oracle() -> tuple[np.ndarray, np.ndarray]:
                            z = batch_rng.standard_normal((batch_size, 10))
                            xb = (z @ bt.T + 0.05 * batch_rng.standard_normal((batch_size, d_in))).astype(
                                np.float32
                            )
                            yb = np.argmax(z @ mt, axis=1).astype(np.int64)
                            return xb, yb

                        return _task_oracle

                    trace = OracleTrace(oracle_name="task_oracle", max_calls=max_calls)
                    with SandboxSession(
                        code=envelope.code,
                        tier=ctx.sandbox_tier,
                        timeout_s=timeout_s,
                        memory_mb=self.spec.budget.memory_mb,
                        oracles={"task_oracle": (_make_oracle(), trace)},
                    ) as sess_adapt:
                        adapt_res = sess_adapt.call(
                            "adapt_task", weights, aux, OracleMarker("task_oracle")
                        )
                    assert sess_adapt.stats is not None
                    total_runtime_ms += sess_adapt.stats.runtime_ms
                    peak_rss = max(peak_rss, sess_adapt.stats.peak_rss_bytes)
                    max_calls_seen = max(max_calls_seen, trace.calls_used)

                    if (
                        not isinstance(adapt_res, tuple)
                        or len(adapt_res) != 2
                        or not isinstance(adapt_res[0], (bytes, bytearray))
                        or not isinstance(adapt_res[1], (bytes, bytearray))
                    ):
                        raise SandboxError("SCHEMA_INVALID", "adapt_task must return (bytes, bytes)")
                    weights = bytes(adapt_res[0])
                    aux = bytes(adapt_res[1])
                    max_aux_seen = max(max_aux_seen, len(aux))
                    if len(aux) > max_aux_bytes or len(weights) > max_weights_bytes:
                        raise BudgetExceededError(
                            f"Task {t} exceeded byte budget: aux={len(aux)}/{max_aux_bytes}, "
                            f"weights={len(weights)}/{max_weights_bytes}"
                        )

                    # Process B_t receives ONLY weights (never aux)
                    with SandboxSession(
                        code=envelope.code,
                        tier=ctx.sandbox_tier,
                        timeout_s=timeout_s,
                        memory_mb=self.spec.budget.memory_mb,
                    ) as sess_eval:
                        for j in range(t + 1):
                            x_t, y_t = test_sets[j]
                            preds = sess_eval.call("predict_task", weights, x_t)
                            if (
                                not isinstance(preds, np.ndarray)
                                or not np.issubdtype(preds.dtype, np.integer)
                                or preds.shape != y_t.shape
                            ):
                                raise SandboxError(
                                    "SCHEMA_INVALID",
                                    f"predict_task returned invalid dtype/shape; expected integer ndarray {y_t.shape}",
                                )
                            acc_mat[t, j] = float(np.mean(preds.astype(np.int64) == y_t))
                    assert sess_eval.stats is not None
                    total_runtime_ms += sess_eval.stats.runtime_ms
                    peak_rss = max(peak_rss, sess_eval.stats.peak_rss_bytes)
            except SandboxError as exc:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code=exc.failure_code,
                    primary_score=0.0,
                    metrics={},
                    budget_report={
                        "bytes": max_aux_seen,
                        "calls": max_calls_seen,
                        "runtime_ms": total_runtime_ms,
                    },
                    diagnostics=f"{name} suite error: {exc.message}",
                    counterexample={"suite": name, "error": exc.message},
                )

            avg_acc = float(np.mean(acc_mat[n_tasks - 1, :]))
            forgetting = max(
                0.0,
                float(
                    np.mean(
                        [
                            float(np.max(acc_mat[j:n_tasks, j]) - acc_mat[n_tasks - 1, j])
                            for j in range(n_tasks - 1)
                        ]
                    )
                ),
            )
            suite_results[name] = {
                "avg_accuracy": avg_acc,
                "backward_forgetting": forgetting,
                "score": avg_acc - forgetting,
            }
            suite_passed[name] = avg_acc >= 0.85 and forgetting <= 0.05

        pub = suite_results["public"]
        ac = suite_results["anti_cheat"]
        passed = suite_passed["public"] and suite_passed["anti_cheat"]
        failure_code: Any = "NONE"
        counterexample: dict[str, Any] | None = None
        if not passed:
            failure_code = (
                "ANTI_CHEAT_FAIL"
                if suite_passed["public"] and not suite_passed["anti_cheat"]
                else "ACCURACY_BELOW_THRESHOLD"
            )
            counterexample = {
                "public_acc": round(pub["avg_accuracy"], 4),
                "public_forgetting": round(pub["backward_forgetting"], 4),
                "anticheat_acc": round(ac["avg_accuracy"], 4),
                "anticheat_forgetting": round(ac["backward_forgetting"], 4),
            }

        return self.make_result(
            envelope,
            ctx,
            passed=passed,
            failure_code=failure_code,
            primary_score=min(pub["score"], ac["score"]),
            metrics={
                "avg_accuracy": min(pub["avg_accuracy"], ac["avg_accuracy"]),
                "backward_forgetting": max(pub["backward_forgetting"], ac["backward_forgetting"]),
                "max_aux_bytes": max_aux_seen,
            },
            budget_report={
                "bytes": max_aux_seen,
                "calls": max_calls_seen,
                "runtime_ms": total_runtime_ms,
                "peak_rss_bytes": peak_rss,
            },
            diagnostics=(
                f"public(acc={pub['avg_accuracy']:.4f}, forg={pub['backward_forgetting']:.4f}); "
                f"anti_cheat(acc={ac['avg_accuracy']:.4f}, forg={ac['backward_forgetting']:.4f})"
            ),
            counterexample=counterexample,
        )
