"""Evaluator for b1-sparse-routing: <=1% block routing with <=2.5% index budget."""

from __future__ import annotations

import math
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
    "task_id": "b1-sparse-routing",
    "N_blocks": 2000,
    "B": 16,
    "d": 64,
    "Q_n": 64,
    "k_budget": 20,
    "max_index_ratio": 0.025,
    "top5_recall_min": 0.85,
}


def _generate_routing_suite(
    seed_bytes: bytes, n_blocks: int = 2000, block_size: int = 16, d: int = 64, q_n: int = 64
) -> tuple[np.ndarray, np.ndarray]:
    rng = seed_to_rng(seed_bytes)
    centers = 0.3 * rng.standard_normal((n_blocks, 1, d))
    blocks = (centers + 0.5 * rng.standard_normal((n_blocks, block_size, d))).astype(np.float32)
    queries = rng.standard_normal((q_n, d)).astype(np.float32)
    planted = rng.choice(n_blocks, size=q_n * 5, replace=False)
    for qi in range(q_n):
        for m in range(5):
            bi = int(planted[qi * 5 + m])
            slot = int(rng.integers(0, block_size))
            blocks[bi, slot] = (1.4 * queries[qi] + 0.1 * rng.standard_normal(d)).astype(np.float32)
    return blocks, queries


class B1SparseRoutingEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b1-sparse-routing",
        bottleneck_id="B1",
        title="Sparse KV Block Routing (<= 1% blocks, <= 2.5% index)",
        title_zh="稀疏 KV 块路由 (<= 1% 块选择, <= 2.5% 索引)",
        description=(
            "Build a compressed routing index <= 2.5% of KV block bytes in Process A, then select "
            "<= 1% of blocks per query in Process B without access to raw blocks."
        ),
        description_zh=(
            "在进程 A 中构建不超过原 KV 块字节数 2.5% 的索引，并在无原始块访问权限的进程 B 中"
            "每次查询仅选择 <= 1% 的块。"
        ),
        track="track_b_python",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=30.0, memory_mb=512, max_bytes=204800, max_calls=20),
        api_signature=TaskApiSignature(
            functions=["build_index", "select_blocks"],
            entrypoint_module="submission",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="top5_key_recall",
            direction="max",
            pass_threshold=0.85,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id=None,
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        suites = [("public", ctx.public_seed), ("anti_cheat", ctx.anti_cheat_seed)]
        n_blocks = 2000
        block_size = 16
        d = 64
        q_n = 64
        k_budget = math.floor(0.01 * n_blocks)
        timeout_s = self.spec.budget.time_limit_s * ctx.timeout_scale

        recalls: dict[str, float] = {}
        max_index_bytes = 0
        total_runtime_ms = 0.0
        peak_rss = 0

        for name, seed_bytes in suites:
            blocks, queries = _generate_routing_suite(
                seed_bytes, n_blocks=n_blocks, block_size=block_size, d=d, q_n=q_n
            )
            max_index = int(0.025 * blocks.nbytes)

            try:
                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                ) as sess_a:
                    index_bytes = sess_a.call("build_index", blocks)
                assert sess_a.stats is not None
                total_runtime_ms += sess_a.stats.runtime_ms
                peak_rss = max(peak_rss, sess_a.stats.peak_rss_bytes)

                if not isinstance(index_bytes, (bytes, bytearray)):
                    raise SandboxError("SCHEMA_INVALID", "build_index must return bytes")
                index_bytes = bytes(index_bytes)
                max_index_bytes = max(max_index_bytes, len(index_bytes))
                if len(index_bytes) > max_index:
                    raise BudgetExceededError(
                        f"build_index returned {len(index_bytes)} B > {max_index} B"
                    )

                flat_keys = blocks.reshape(n_blocks * block_size, d).astype(np.float64)
                all_scores = queries.astype(np.float64) @ flat_keys.T

                q_recalls: list[float] = []
                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                ) as sess_b:
                    for qi in range(q_n):
                        sel = sess_b.call("select_blocks", index_bytes, queries[qi], k_budget)
                        if not isinstance(sel, list):
                            raise SandboxError("SCHEMA_INVALID", "select_blocks must return list[int]")
                        if len(sel) > k_budget:
                            raise BudgetExceededError(
                                f"select_blocks returned {len(sel)} blocks > k_budget={k_budget}"
                            )
                        seen: set[int] = set()
                        for b_id in sel:
                            if isinstance(b_id, bool) or not isinstance(b_id, int):
                                raise SandboxError(
                                    "SCHEMA_INVALID", "select_blocks elements must be int"
                                )
                            if b_id < 0 or b_id >= n_blocks or b_id in seen:
                                raise BudgetExceededError(
                                    f"Invalid or duplicate block index {b_id}"
                                )
                            seen.add(b_id)

                        top5_tokens = np.argpartition(all_scores[qi], -5)[-5:]
                        hits = sum(1 for tok in top5_tokens.tolist() if (tok // block_size) in seen)
                        q_recalls.append(hits / 5.0)

                assert sess_b.stats is not None
                total_runtime_ms += sess_b.stats.runtime_ms
                peak_rss = max(peak_rss, sess_b.stats.peak_rss_bytes)
                recalls[name] = float(np.mean(q_recalls))
            except SandboxError as exc:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code=exc.failure_code,
                    primary_score=0.0,
                    metrics={},
                    budget_report={"bytes": max_index_bytes, "calls": k_budget, "runtime_ms": total_runtime_ms},
                    diagnostics=f"{name} suite error: {exc.message}",
                    counterexample={"suite": name, "error": exc.message},
                )

        pub_r = recalls["public"]
        ac_r = recalls["anti_cheat"]
        passed = pub_r >= 0.85 and ac_r >= 0.85
        failure_code: Any = "NONE"
        counterexample: dict[str, Any] | None = None
        if not passed:
            failure_code = (
                "ANTI_CHEAT_FAIL"
                if (pub_r >= 0.85 and ac_r < 0.85)
                else "ACCURACY_BELOW_THRESHOLD"
            )
            counterexample = {
                "public_recall": round(pub_r, 4),
                "anticheat_recall": round(ac_r, 4),
                "k_budget": k_budget,
            }

        return self.make_result(
            envelope,
            ctx,
            passed=passed,
            failure_code=failure_code,
            primary_score=min(pub_r, ac_r),
            metrics={
                "recall_public": pub_r,
                "recall_anticheat": ac_r,
                "index_bytes": max_index_bytes,
                "k_budget": k_budget,
            },
            budget_report={
                "bytes": max_index_bytes,
                "calls": k_budget,
                "runtime_ms": total_runtime_ms,
                "peak_rss_bytes": peak_rss,
            },
            diagnostics=(
                f"public_top5_recall={pub_r:.4f}, anti_cheat_top5_recall={ac_r:.4f}, "
                f"index={max_index_bytes}/{int(0.025 * 2000 * 16 * 64 * 4)} B"
            ),
            counterexample=counterexample,
        )
