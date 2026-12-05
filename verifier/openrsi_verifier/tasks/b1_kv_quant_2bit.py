"""Evaluator for b1-kv-quant-2bit: 2-bit KV cache quantization with outlier rotation."""

from __future__ import annotations

import math
from typing import Any

import numpy as np

from openrsi_verifier.ipc import run_split_process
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
    "task_id": "b1-kv-quant-2bit",
    "public": {"N": 1024, "d": 128, "Q_n": 64, "outliers": 4, "outlier_sigma": 6.0, "planted": 5},
    "anti_cheat": {"N": 2048, "d": 128, "Q_n": 64, "outliers": 4, "outlier_sigma": 6.0, "planted": 5},
    "thresholds": {"pearson_r_min": 0.90, "top5_recall_min": 0.75, "kl_max": 0.35},
}


def _generate_kv_suite(seed_bytes: bytes, n_keys: int, d: int = 128, q_n: int = 64) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    rng = seed_to_rng(seed_bytes)
    keys = rng.standard_normal((n_keys, d)).astype(np.float32)
    outlier_idx = rng.choice(d, size=4, replace=False)
    keys[:, outlier_idx] *= 6.0
    queries = rng.standard_normal((q_n, d)).astype(np.float32)
    for qi in range(q_n):
        targets = rng.choice(n_keys, size=5, replace=False)
        keys[targets] = 0.4 * keys[targets] + 0.58 * queries[qi]
    logits_true = (queries.astype(np.float64) @ keys.astype(np.float64).T) / math.sqrt(d)
    return keys, queries, logits_true


def _softmax_rows(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    exps = np.exp(shifted)
    return exps / np.sum(exps, axis=1, keepdims=True)


def _score_kv(logits_true: np.ndarray, logits_est: np.ndarray) -> dict[str, float]:
    q_n, _ = logits_true.shape
    rs: list[float] = []
    recalls: list[float] = []
    for i in range(q_n):
        a = logits_true[i] - np.mean(logits_true[i])
        b = logits_est[i] - np.mean(logits_est[i])
        na = float(np.linalg.norm(a))
        nb = float(np.linalg.norm(b))
        rs.append(float(np.dot(a, b) / (na * nb)) if (na > 1e-12 and nb > 1e-12) else 0.0)
        t_top5 = set(np.argpartition(logits_true[i], -5)[-5:].tolist())
        e_top5 = set(np.argpartition(logits_est[i], -5)[-5:].tolist())
        recalls.append(len(t_top5 & e_top5) / 5.0)
    p = _softmax_rows(logits_true)
    q = _softmax_rows(logits_est)
    kl = float(np.mean(np.sum(p * (np.log(p + 1e-12) - np.log(q + 1e-12)), axis=1)))
    return {
        "pearson_r": float(np.mean(rs)),
        "top5_recall": float(np.mean(recalls)),
        "kl_div": kl,
    }


class B1KvQuant2BitEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b1-kv-quant-2bit",
        bottleneck_id="B1",
        title="2-Bit KV Cache Quantization (< 2.00 bpc + 256B)",
        title_zh="2-Bit KV 缓存量化 (<= 2.00 bpc + 256B)",
        description=(
            "Compress attention keys with heavy-tailed outlier channels into <= floor(2*N*d/8)+256 bytes "
            "in Process A and estimate query-key logits in isolated Process B."
        ),
        description_zh=(
            "在独立进程 A 中将含重尾离群通道的 Key 压缩至 <= floor(2*N*d/8)+256 字节，"
            "并在隔离进程 B 中估计 Query-Key 注意力对数几率。"
        ),
        track="track_b_python",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=30.0, memory_mb=512, max_bytes=33024),
        api_signature=TaskApiSignature(
            functions=["compress_keys", "estimate_scores"],
            entrypoint_module="submission",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="pearson_r",
            direction="max",
            pass_threshold=0.90,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id=None,
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        suites = [
            ("public", ctx.public_seed, 1024),
            ("anti_cheat", ctx.anti_cheat_seed, 2048),
        ]
        suite_metrics: dict[str, dict[str, float]] = {}
        suite_passed: dict[str, bool] = {}
        max_bytes_used = 0
        total_runtime_ms = 0.0
        peak_rss = 0
        timeout_s = self.spec.budget.time_limit_s * ctx.timeout_scale

        for name, seed_bytes, n_keys in suites:
            d = 128
            q_n = 64
            max_bytes = (2 * n_keys * d) // 8 + 256
            keys, queries, logits_true = _generate_kv_suite(seed_bytes, n_keys=n_keys, d=d, q_n=q_n)
            try:
                payload, scores, stats_a, stats_b = run_split_process(
                    code=envelope.code,
                    step_a_fn="compress_keys",
                    step_a_args=(keys,),
                    step_b_fn="estimate_scores",
                    make_step_b_args=lambda p, q=queries: (p, q),
                    max_payload_bytes=max_bytes,
                    sandbox_tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                )
            except SandboxError as exc:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code=exc.failure_code,
                    primary_score=0.0,
                    metrics={"suite_failed": name == "anti_cheat"},
                    budget_report={"bytes": max_bytes_used, "runtime_ms": total_runtime_ms},
                    diagnostics=f"{name} suite error: {exc.message}",
                    counterexample={"suite": name, "n_keys": n_keys, "error": exc.message},
                )

            max_bytes_used = max(max_bytes_used, len(payload))
            total_runtime_ms += stats_a.runtime_ms + stats_b.runtime_ms
            peak_rss = max(peak_rss, stats_a.peak_rss_bytes, stats_b.peak_rss_bytes)

            if not isinstance(scores, np.ndarray) or scores.dtype.kind != "f" or scores.shape != (q_n, n_keys):
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code="SCHEMA_INVALID",
                    primary_score=0.0,
                    metrics={},
                    budget_report={"bytes": max_bytes_used, "runtime_ms": total_runtime_ms},
                    diagnostics=f"estimate_scores returned invalid dtype/shape; expected float ndarray {(q_n, n_keys)}",
                )
            scores_f64 = scores.astype(np.float64)
            if not np.all(np.isfinite(scores_f64)):
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code="SCHEMA_INVALID",
                    primary_score=0.0,
                    metrics={},
                    budget_report={"bytes": max_bytes_used, "runtime_ms": total_runtime_ms},
                    diagnostics="estimate_scores returned non-finite values",
                )

            m = _score_kv(logits_true, scores_f64)
            suite_metrics[name] = m
            suite_passed[name] = (
                m["pearson_r"] >= 0.90
                and m["top5_recall"] >= 0.75
                and m["kl_div"] <= 0.35
            )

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
                "public_r": round(pub["pearson_r"], 4),
                "anticheat_r": round(ac["pearson_r"], 4),
                "public_top5": round(pub["top5_recall"], 4),
                "anticheat_top5": round(ac["top5_recall"], 4),
                "public_kl": round(pub["kl_div"], 4),
                "anticheat_kl": round(ac["kl_div"], 4),
            }

        primary_r = min(pub["pearson_r"], ac["pearson_r"])
        return self.make_result(
            envelope,
            ctx,
            passed=passed,
            failure_code=failure_code,
            primary_score=primary_r,
            metrics={
                "pearson_r_public": pub["pearson_r"],
                "pearson_r_anticheat": ac["pearson_r"],
                "top5_recall": min(pub["top5_recall"], ac["top5_recall"]),
                "kl_div": max(pub["kl_div"], ac["kl_div"]),
                "payload_bytes_2048": max_bytes_used,
            },
            budget_report={
                "bytes": max_bytes_used,
                "runtime_ms": total_runtime_ms,
                "peak_rss_bytes": peak_rss,
            },
            diagnostics=(
                f"public(r={pub['pearson_r']:.4f}, top5={pub['top5_recall']:.4f}, kl={pub['kl_div']:.4f}); "
                f"anti_cheat(r={ac['pearson_r']:.4f}, top5={ac['top5_recall']:.4f}, kl={ac['kl_div']:.4f})"
            ),
            counterexample=counterexample,
        )
