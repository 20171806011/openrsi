"""Evaluator for b5-length-extrapolation: train at L<=16, extrapolate to L=1024."""

from __future__ import annotations

from typing import Any

import numpy as np

from openrsi_verifier.ipc import BudgetExceededError, SandboxSession
from openrsi_verifier.models import (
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
    "task_id": "b5-length-extrapolation",
    "n_states": 4,
    "vocab_size": 4,
    "train_n": 256,
    "train_len": 16,
    "test_n": 128,
    "eval_lengths": [16, 64, 256, 1024],
    "max_model_bytes": 32768,
    "acc_min": 0.95,
}


def _generate_automaton_suite(
    seed_bytes: bytes,
    train_n: int = 256,
    train_len: int = 16,
    test_n: int = 128,
    eval_lengths: tuple[int, ...] = (16, 64, 256, 1024),
) -> tuple[np.ndarray, np.ndarray, dict[int, tuple[np.ndarray, np.ndarray]]]:
    rng = seed_to_rng(seed_bytes)
    # delta[state, token] -> next_state; each token column is a permutation in S_4
    delta = np.zeros((4, 4), dtype=np.int64)
    for tok in range(4):
        delta[:, tok] = rng.permutation(4)

    def _rollout(n: int, length: int) -> tuple[np.ndarray, np.ndarray]:
        seqs = rng.integers(0, 4, size=(n, length), dtype=np.int64)
        targets = np.zeros((n, length), dtype=np.int64)
        states = np.zeros(n, dtype=np.int64)
        for t in range(length):
            states = delta[states, seqs[:, t]]
            targets[:, t] = states
        return seqs, targets

    train_seqs, train_targets = _rollout(train_n, train_len)
    test_suites = {length: _rollout(test_n, length) for length in eval_lengths}
    return train_seqs, train_targets, test_suites


class B5LengthExtrapolationEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b5-length-extrapolation",
        bottleneck_id="B5",
        title="Algorithmic Length Extrapolation (L<=16 -> L=1024, <=32 KB)",
        title_zh="算法长度外推 (L<=16 训练 -> L=1024 测试, <=32 KB)",
        description=(
            "Fit an automaton transduction model (model_bytes <= 32,768 B) on L<=16 sequences in Process A, "
            "then generalize at >= 0.95 accuracy across L in {16, 64, 256, 1024} in Process B."
        ),
        description_zh=(
            "在进程 A 中仅基于长度 L<=16 的序列拟合模型（<= 32,768 B），"
            "随后在隔离进程 B 中对 L in {16, 64, 256, 1024} 全部达到 >= 0.95 准确率。"
        ),
        track="track_b_python",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=30.0, memory_mb=512, max_bytes=32768),
        api_signature=TaskApiSignature(
            functions=["fit", "predict"],
            entrypoint_module="submission",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="min_extrap_accuracy",
            direction="max",
            pass_threshold=0.95,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id=None,
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        suites = [("public", ctx.public_seed), ("anti_cheat", ctx.anti_cheat_seed)]
        eval_lengths = (16, 64, 256, 1024)
        max_bytes = 32768
        timeout_s = self.spec.budget.time_limit_s * ctx.timeout_scale

        suite_accs: dict[str, dict[int, float]] = {}
        suite_min_acc: dict[str, float] = {}
        max_model_bytes = 0
        total_runtime_ms = 0.0
        peak_rss = 0

        for name, seed_bytes in suites:
            train_seqs, train_targets, test_suites = _generate_automaton_suite(
                seed_bytes, eval_lengths=eval_lengths
            )
            try:
                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                ) as sess_a:
                    model_bytes = sess_a.call("fit", train_seqs, train_targets)
                assert sess_a.stats is not None
                total_runtime_ms += sess_a.stats.runtime_ms
                peak_rss = max(peak_rss, sess_a.stats.peak_rss_bytes)

                if not isinstance(model_bytes, (bytes, bytearray)):
                    raise SandboxError("SCHEMA_INVALID", "fit must return bytes")
                model_bytes = bytes(model_bytes)
                max_model_bytes = max(max_model_bytes, len(model_bytes))
                if len(model_bytes) > max_bytes:
                    raise BudgetExceededError(
                        f"fit model_bytes {len(model_bytes)} B > {max_bytes} B"
                    )

                accs: dict[int, float] = {}
                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                ) as sess_b:
                    for length in eval_lengths:
                        test_x, test_y = test_suites[length]
                        preds = sess_b.call("predict", model_bytes, test_x)
                        if (
                            not isinstance(preds, np.ndarray)
                            or not np.issubdtype(preds.dtype, np.integer)
                            or preds.shape != test_y.shape
                        ):
                            raise SandboxError(
                                "SCHEMA_INVALID",
                                f"predict(L={length}) returned invalid dtype/shape; expected integer ndarray {test_y.shape}",
                            )
                        accs[length] = float(np.mean(preds.astype(np.int64) == test_y))
                assert sess_b.stats is not None
                total_runtime_ms += sess_b.stats.runtime_ms
                peak_rss = max(peak_rss, sess_b.stats.peak_rss_bytes)
            except SandboxError as exc:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code=exc.failure_code,
                    primary_score=0.0,
                    metrics={},
                    budget_report={"bytes": max_model_bytes, "runtime_ms": total_runtime_ms},
                    diagnostics=f"{name} suite error: {exc.message}",
                    counterexample={"suite": name, "error": exc.message},
                )

            suite_accs[name] = accs
            suite_min_acc[name] = min(accs.values())

        pub_min = suite_min_acc["public"]
        ac_min = suite_min_acc["anti_cheat"]
        passed = pub_min >= 0.95 and ac_min >= 0.95
        failure_code: Any = "NONE"
        counterexample: dict[str, Any] | None = None
        if not passed:
            failure_code = (
                "ANTI_CHEAT_FAIL"
                if (pub_min >= 0.95 and ac_min < 0.95)
                else "ACCURACY_BELOW_THRESHOLD"
            )
            counterexample = {
                "public_accs": {str(k): round(v, 4) for k, v in suite_accs["public"].items()},
                "anticheat_accs": {str(k): round(v, 4) for k, v in suite_accs["anti_cheat"].items()},
            }

        return self.make_result(
            envelope,
            ctx,
            passed=passed,
            failure_code=failure_code,
            primary_score=min(pub_min, ac_min),
            metrics={
                "acc_L16": min(suite_accs["public"][16], suite_accs["anti_cheat"][16]),
                "acc_L64": min(suite_accs["public"][64], suite_accs["anti_cheat"][64]),
                "acc_L256": min(suite_accs["public"][256], suite_accs["anti_cheat"][256]),
                "acc_L1024": min(suite_accs["public"][1024], suite_accs["anti_cheat"][1024]),
                "model_bytes": max_model_bytes,
            },
            budget_report={
                "bytes": max_model_bytes,
                "runtime_ms": total_runtime_ms,
                "peak_rss_bytes": peak_rss,
            },
            diagnostics=(
                f"public_min={pub_min:.4f}, anti_cheat_min={ac_min:.4f}, "
                f"L1024={min(suite_accs['public'][1024], suite_accs['anti_cheat'][1024]):.4f}"
            ),
            counterexample=counterexample,
        )
