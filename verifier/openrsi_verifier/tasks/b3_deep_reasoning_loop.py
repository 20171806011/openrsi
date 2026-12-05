"""Evaluator for b3-deep-reasoning-loop: bounded <=48 step_oracle graph reasoning."""

from __future__ import annotations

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
    "task_id": "b3-deep-reasoning-loop",
    "instances_per_suite": 10,
    "depth_min": 20,
    "depth_max": 40,
    "max_calls": 48,
    "solve_rate_min": 0.90,
}


def _generate_b3_instance(rng: np.random.Generator) -> dict[str, Any]:
    depth = int(rng.integers(20, 41))
    edges: list[tuple[int, int]] = []
    node_depth: list[int] = list(range(depth + 1))
    is_valid: list[bool] = [True] * (depth + 1)

    for k in range(depth):
        edges.append((k, k + 1))
        for decoy_idx in range(3):
            d_id = len(is_valid)
            is_valid.append(False)
            node_depth.append(k + 1)
            edges.append((k, d_id))
            if decoy_idx == 0 and float(rng.random()) < 0.40:
                trap_id = len(is_valid)
                is_valid.append(False)
                node_depth.append(k + 2)
                edges.append((d_id, trap_id))

    n_nodes = len(is_valid)
    perm = rng.permutation(n_nodes).tolist()
    inv_perm = [0] * n_nodes
    for orig_id, new_id in enumerate(perm):
        inv_perm[new_id] = orig_id

    adj: list[list[int]] = [[] for _ in range(n_nodes)]
    for u, v in edges:
        pu, pv = perm[u], perm[v]
        adj[pu].append(pv)
    for u in range(n_nodes):
        adj[u] = sorted(set(adj[u]))

    start = perm[0]
    goal = perm[depth]

    h_est: list[float] = [0.0] * n_nodes
    node_features: list[list[float]] = []
    true_dist: dict[int, int] = {}
    valid_set: set[int] = set()

    for new_id in range(n_nodes):
        orig = inv_perm[new_id]
        d_k = node_depth[orig]
        rem = max(0, depth - d_k)
        if is_valid[orig]:
            valid_set.add(new_id)
            true_dist[new_id] = rem
            h_est[new_id] = float(max(0.0, rem + float(rng.normal(0.0, 0.20))))
            clue = float(np.clip(0.80 + rng.normal(0.0, 0.12), 0.0, 1.0))
        else:
            true_dist[new_id] = -1
            deceptive = max(1, rem - int(rng.integers(1, 5)))
            h_est[new_id] = float(deceptive)
            clue = float(np.clip(0.35 + rng.normal(0.0, 0.14), 0.0, 1.0))
        node_features.append([float(d_k) / float(depth), clue])

    return {
        "problem_meta": {
            "n_nodes": n_nodes,
            "start": start,
            "goal": goal,
            "depth_hint": depth,
            "adj": adj,
            "h_est": h_est,
            "node_features": node_features,
        },
        "valid_set": valid_set,
        "true_dist": true_dist,
    }


class B3DeepReasoningLoopEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b3-deep-reasoning-loop",
        bottleneck_id="B3",
        title="Bounded Deep Reasoning Loop (<= 48 step_oracle calls)",
        title_zh="有界深度推理循环 (<= 48 次 step_oracle 调用)",
        description=(
            "Navigate permuted deceptive reasoning DAGs of depth 20..40 to the goal node "
            "using <= 48 host-enforced frontier step_oracle calls per instance."
        ),
        description_zh=(
            "在深度 20..40 的扰动欺骗性推理有向无环图中，以每实例 <= 48 次"
            "宿主可达性检查 step_oracle 调用到达目标节点。"
        ),
        track="track_b_python",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=30.0, memory_mb=512, max_calls=48, max_steps=48),
        api_signature=TaskApiSignature(
            functions=["solve_reasoning_chain"],
            entrypoint_module="submission",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="solve_rate",
            direction="max",
            pass_threshold=0.90,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id=None,
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        suites = [("public", ctx.public_seed), ("anti_cheat", ctx.anti_cheat_seed)]
        n_instances = 10
        max_calls = 48
        timeout_s = self.spec.budget.time_limit_s * ctx.timeout_scale

        solve_rates: dict[str, float] = {}
        step_counts: list[int] = []
        total_runtime_ms = 0.0
        peak_rss = 0

        for name, seed_bytes in suites:
            rng = seed_to_rng(seed_bytes)
            instances = [_generate_b3_instance(rng) for _ in range(n_instances)]
            solved = 0

            active_state: dict[str, Any] = {}
            trace = OracleTrace(oracle_name="step_oracle", max_calls=max_calls)

            def _step_oracle(node: int) -> dict[str, Any]:
                n_nodes = active_state["n_nodes"]
                adj = active_state["adj"]
                goal = active_state["goal"]
                valid_set = active_state["valid_set"]
                true_dist = active_state["true_dist"]
                frontier_valid = active_state["frontier_valid"]
                goal_reached = active_state["goal_reached"]
                if isinstance(node, bool) or not isinstance(node, int) or not (0 <= node < n_nodes):
                    raise ValueError(f"Invalid node id: {node!r}")
                reachable = node in frontier_valid
                if reachable:
                    frontier_valid.update(adj[node])
                is_v = reachable and (node in valid_set)
                is_g = reachable and (node == goal)
                if is_g:
                    goal_reached["flag"] = True
                return {
                    "valid": is_v,
                    "reachable": reachable,
                    "is_goal": is_g,
                    "true_dist": true_dist[node] if is_v else -1,
                }

            try:
                with SandboxSession(
                    code=envelope.code,
                    tier=ctx.sandbox_tier,
                    timeout_s=timeout_s,
                    memory_mb=self.spec.budget.memory_mb,
                    oracles={"step_oracle": (_step_oracle, trace)},
                    prewarm=2,
                    needs_numpy=False,
                ) as sess:
                    for inst in instances:
                        meta = inst["problem_meta"]
                        adj = meta["adj"]
                        start = meta["start"]
                        goal = meta["goal"]
                        active_state["n_nodes"] = meta["n_nodes"]
                        active_state["adj"] = adj
                        active_state["goal"] = goal
                        active_state["valid_set"] = inst["valid_set"]
                        active_state["true_dist"] = inst["true_dist"]
                        active_state["frontier_valid"] = {start}
                        active_state["goal_reached"] = {"flag": False}

                        trace.calls_used = 0
                        trace.rejected_calls = 0
                        trace.exceeded = False

                        res = sess.call(
                            "solve_reasoning_chain",
                            meta,
                            OracleMarker("step_oracle"),
                            reset_ns=True,
                        )
                        step_counts.append(trace.calls_used)
                        n_nodes = meta["n_nodes"]
                        path_ok = False
                        if (
                            isinstance(res, list)
                            and len(res) >= 2
                            and all(
                                isinstance(x, int) and not isinstance(x, bool) and 0 <= x < n_nodes
                                for x in res
                            )
                            and res[0] == start
                            and res[-1] == goal
                        ):
                            path_ok = all(
                                b_node in adj[a_node] for a_node, b_node in zip(res, res[1:])
                            )
                        if active_state["goal_reached"]["flag"] and path_ok:
                            solved += 1
                assert sess.stats is not None
                total_runtime_ms += sess.stats.runtime_ms
                peak_rss = max(peak_rss, sess.stats.peak_rss_bytes)
            except SandboxError as exc:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code=exc.failure_code,
                    primary_score=0.0,
                    metrics={},
                    budget_report={
                        "calls": max(step_counts, default=trace.calls_used),
                        "steps": max(step_counts, default=trace.calls_used),
                        "runtime_ms": total_runtime_ms,
                    },
                    diagnostics=f"{name} suite error: {exc.message}",
                    counterexample={"suite": name, "error": exc.message},
                )

            solve_rates[name] = solved / float(n_instances)

        pub_rate = solve_rates["public"]
        ac_rate = solve_rates["anti_cheat"]
        passed = pub_rate >= 0.90 and ac_rate >= 0.90
        failure_code: Any = "NONE"
        counterexample: dict[str, Any] | None = None
        if not passed:
            failure_code = (
                "ANTI_CHEAT_FAIL"
                if (pub_rate >= 0.90 and ac_rate < 0.90)
                else "ACCURACY_BELOW_THRESHOLD"
            )
            counterexample = {
                "public_solve_rate": pub_rate,
                "anticheat_solve_rate": ac_rate,
                "max_steps_used": max(step_counts, default=0),
            }

        return self.make_result(
            envelope,
            ctx,
            passed=passed,
            failure_code=failure_code,
            primary_score=min(pub_rate, ac_rate),
            metrics={
                "solve_rate_public": pub_rate,
                "solve_rate_anticheat": ac_rate,
                "mean_steps": float(np.mean(step_counts)) if step_counts else 0.0,
                "max_steps": max(step_counts, default=0),
            },
            budget_report={
                "calls": max(step_counts, default=0),
                "steps": max(step_counts, default=0),
                "runtime_ms": total_runtime_ms,
                "peak_rss_bytes": peak_rss,
            },
            diagnostics=(
                f"public_solve_rate={pub_rate:.2f}, anti_cheat_solve_rate={ac_rate:.2f}, "
                f"mean_steps={float(np.mean(step_counts)):.2f}, max_steps={max(step_counts, default=0)}"
            ),
            counterexample=counterexample,
        )
