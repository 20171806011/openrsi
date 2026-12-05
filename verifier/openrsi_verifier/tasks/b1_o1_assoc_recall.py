"""Evaluator for b1-o1-assoc-recall: O(1)-memory streaming associative recall."""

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
from openrsi_verifier.seeds import seed_to_int, seed_to_rng
from openrsi_verifier.tasks.base import TaskEvaluator, compute_spec_sha256

_PARAMS = {
    "task_id": "b1-o1-assoc-recall",
    "T": 16384,
    "C": 512,
    "M": 40,
    "d_k": 64,
    "d_v": 64,
    "rank_bg": 12,
    "max_bytes": 65536,
    "thresholds": {"needle_cos_min": 0.88, "top1_acc_min": 0.90},
}


def _row_norm(x: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(x, axis=1, keepdims=True)
    return x / np.maximum(norms, 1e-12)


def _generate_assoc_suite(
    seed_bytes: bytes,
    total_len: int = 16384,
    m_needles: int = 40,
    d_k: int = 64,
    d_v: int = 64,
    rank_bg: int = 12,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    rng = seed_to_rng(seed_bytes)
    uk, _ = np.linalg.qr(rng.standard_normal((d_k, rank_bg)))
    z = rng.standard_normal((total_len, rank_bg))
    k_all = _row_norm(z @ uk.T + 0.06 * rng.standard_normal((total_len, d_k))).astype(np.float32)
    v_all = _row_norm(rng.standard_normal((total_len, d_v))).astype(np.float32)

    p_perp = np.eye(d_k) - uk @ uk.T
    k_needles = _row_norm(rng.standard_normal((m_needles, d_k)) @ p_perp).astype(np.float32)
    v_needles = _row_norm(rng.standard_normal((m_needles, d_v))).astype(np.float32)

    needle_pos = rng.choice(total_len, size=m_needles, replace=False)
    k_all[needle_pos] = k_needles
    v_all[needle_pos] = v_needles

    q_exact = k_needles.copy()
    q_pert = _row_norm(
        k_needles.astype(np.float64) + 0.015 * rng.standard_normal(k_needles.shape)
    ).astype(np.float32)

    needle_set = set(needle_pos.tolist())
    distractors = [idx for idx in range(total_len) if idx not in needle_set][:200]
    pool = np.vstack([v_needles, v_all[distractors]]).astype(np.float64)
    return k_all, v_all, v_needles.astype(np.float64), q_exact, q_pert, pool


def _score_recall(pred: np.ndarray, target: np.ndarray, pool: np.ndarray) -> tuple[float, float]:
    pred_n = _row_norm(pred.astype(np.float64))
    tgt_n = _row_norm(target.astype(np.float64))
    cos_sim = float(np.mean(np.sum(pred_n * tgt_n, axis=1)))
    sims = pred_n @ pool.T
    top1_idx = np.argmax(sims, axis=1)
    top1_acc = float(np.mean(top1_idx == np.arange(target.shape[0])))
    return cos_sim, top1_acc


class B1O1AssocRecallEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b1-o1-assoc-recall",
        bottleneck_id="B1",
        title="O(1)-Memory Streaming Associative Recall (<= 64 KB)",
        title_zh="O(1) 常数内存流式联想召回 (<= 64 KB)",
        description=(
            "Ingest 16,384 key-value pairs across 32 chunks in Process A while maintaining state <= 65,536 B "
            "after every chunk, then recall 40 planted needles in isolated Process B."
        ),
        description_zh=(
            "在进程 A 中分 32 块流式摄入 16,384 对键值，每步状态严格不超过 65,536 字节，"
            "并在隔离进程 B 中从压缩状态召回 40 个埋入的针向量。"
        ),
        track="track_b_python",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=45.0, memory_mb=512, max_bytes=65536),
        api_signature=TaskApiSignature(
            functions=["init_state", "update_chunk", "query_state"],
            entrypoint_module="submission",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="needle_cosine_sim",
            direction="max",
            pass_threshold=0.88,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id=None,
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        suites = [("public", ctx.public_seed), ("anti_cheat", ctx.anti_cheat_seed)]
        max_bytes_limit = 65536
        chunk_size = 512
        total_len = 16384
        d_k = 64
        d_v = 64
        m_needles = 40
        timeout_s = self.spec.budget.time_limit_s * ctx.timeout_scale

        suite_metrics: dict[str, dict[str, float]] = {}
        suite_passed: dict[str, bool] = {}
        max_state_bytes = 0
        total_runtime_ms = 0.0
        peak_rss = 0

        for name, seed_bytes in suites:
            k_all, v_all, v_needles, q_exact, q_pert, pool = _generate_assoc_suite(
                seed_bytes, total_len=total_len, m_needles=m_needles, d_k=d_k, d_v=d_v
            )
            seed_int = seed_to_int(seed_bytes)

            try:
                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                    prewarm=4,
                ) as sess_a:
                    state = sess_a.call("init_state", d_k, d_v, seed_int)
                    if not isinstance(state, (bytes, bytearray)):
                        raise SandboxError("SCHEMA_INVALID", "init_state must return bytes")
                    state = bytes(state)
                    max_state_bytes = max(max_state_bytes, len(state))
                    if len(state) > max_bytes_limit:
                        raise BudgetExceededError(
                            f"init_state returned {len(state)} B > {max_bytes_limit} B"
                        )

                    for start in range(0, total_len, chunk_size):
                        end = start + chunk_size
                        state = sess_a.call(
                            "update_chunk",
                            state,
                            k_all[start:end],
                            v_all[start:end],
                            reset_ns=True,
                        )
                        if not isinstance(state, (bytes, bytearray)):
                            raise SandboxError("SCHEMA_INVALID", "update_chunk must return bytes")
                        state = bytes(state)
                        max_state_bytes = max(max_state_bytes, len(state))
                        if len(state) > max_bytes_limit:
                            raise BudgetExceededError(
                                f"update_chunk state {len(state)} B > {max_bytes_limit} B"
                            )
                assert sess_a.stats is not None
                total_runtime_ms += sess_a.stats.runtime_ms
                peak_rss = max(peak_rss, sess_a.stats.peak_rss_bytes)

                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                ) as sess_b:
                    pred_exact = sess_b.call("query_state", state, q_exact)
                    pred_pert = sess_b.call("query_state", state, q_pert)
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
                    budget_report={"bytes": max_state_bytes, "runtime_ms": total_runtime_ms},
                    diagnostics=f"{name} suite error: {exc.message}",
                    counterexample={"suite": name, "error": exc.message},
                )

            for label, pred in (("exact", pred_exact), ("pert", pred_pert)):
                if (
                    not isinstance(pred, np.ndarray)
                    or pred.dtype.kind != "f"
                    or pred.shape != (m_needles, d_v)
                    or not np.all(np.isfinite(pred))
                ):
                    return self.make_result(
                        envelope,
                        ctx,
                        passed=False,
                        failure_code="SCHEMA_INVALID",
                        primary_score=0.0,
                        metrics={},
                        budget_report={"bytes": max_state_bytes, "runtime_ms": total_runtime_ms},
                        diagnostics=f"query_state({label}) returned invalid shape/non-finite array",
                    )

            cos_e, top1_e = _score_recall(pred_exact, v_needles, pool)
            cos_p, top1_p = _score_recall(pred_pert, v_needles, pool)
            cos_min = min(cos_e, cos_p)
            top1_min = min(top1_e, top1_p)
            suite_metrics[name] = {
                "cos_exact": cos_e,
                "cos_pert": cos_p,
                "cos_min": cos_min,
                "top1_exact": top1_e,
                "top1_pert": top1_p,
                "top1_min": top1_min,
            }
            suite_passed[name] = cos_min >= 0.88 and top1_min >= 0.90

        pub = suite_metrics["public"]
        ac = suite_metrics["anti_cheat"]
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
                "public_cos_min": round(pub["cos_min"], 4),
                "anticheat_cos_min": round(ac["cos_min"], 4),
                "public_top1_min": round(pub["top1_min"], 4),
                "anticheat_top1_min": round(ac["top1_min"], 4),
            }

        primary_cos = min(pub["cos_min"], ac["cos_min"])
        return self.make_result(
            envelope,
            ctx,
            passed=passed,
            failure_code=failure_code,
            primary_score=primary_cos,
            metrics={
                "cos_public": pub["cos_min"],
                "cos_anticheat": ac["cos_min"],
                "top1_acc": min(pub["top1_min"], ac["top1_min"]),
                "max_state_bytes": max_state_bytes,
            },
            budget_report={
                "bytes": max_state_bytes,
                "runtime_ms": total_runtime_ms,
                "peak_rss_bytes": peak_rss,
            },
            diagnostics=(
                f"public(cos={pub['cos_min']:.4f}, top1={pub['top1_min']:.4f}); "
                f"anti_cheat(cos={ac['cos_min']:.4f}, top1={ac['top1_min']:.4f}); "
                f"max_state={max_state_bytes} B"
            ),
            counterexample=counterexample,
        )
