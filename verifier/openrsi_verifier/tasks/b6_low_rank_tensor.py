"""Evaluator for b6-low-rank-tensor: zero-tolerance exact rational matmul decomposition."""

from __future__ import annotations

import json
import math
import time
from fractions import Fraction
from typing import Any

from openrsi_verifier.models import (
    SubmissionEnvelope,
    TaskApiSignature,
    TaskBudget,
    TaskContext,
    TaskMetricsSpec,
    TaskSpec,
    VerificationResult,
)
from openrsi_verifier.tasks.base import TaskEvaluator, compute_spec_sha256

_PARAMS = {
    "task_id": "b6-low-rank-tensor",
    "shapes": {
        "3,3,3": {"dims": [3, 3, 3], "max_rank": 23},
        "3,4,5": {"dims": [3, 4, 5], "max_rank": 48},
        "4,4,4": {"dims": [4, 4, 4], "max_rank": 49},
    },
    "max_total_rank": 120,
}

_REQUIRED_SHAPES: tuple[tuple[str, tuple[int, int, int], int], ...] = (
    ("3,3,3", (3, 3, 3), 23),
    ("3,4,5", (3, 4, 5), 48),
    ("4,4,4", (4, 4, 4), 49),
)


def _reject_float(token: str) -> Any:
    raise ValueError(f"Floating-point literal forbidden in exact tensor decomposition: {token}")


def _parse_fraction(val: Any) -> Fraction:
    if isinstance(val, bool) or isinstance(val, float):
        raise ValueError(f"Expected int or rational string, got {type(val).__name__}")
    if isinstance(val, int):
        return Fraction(val, 1)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            raise ValueError("Empty rational string")
        return Fraction(s)
    raise ValueError(f"Unsupported scalar entry: {val!r}")


def _parse_matrix(raw: Any, rows: int, rank: int, name: str) -> list[list[Fraction]]:
    if not isinstance(raw, list) or len(raw) != rows:
        raise ValueError(f"Matrix {name} must have {rows} rows")
    mat: list[list[Fraction]] = []
    for r_idx, row in enumerate(raw):
        if not isinstance(row, list) or len(row) != rank:
            raise ValueError(f"Matrix {name} row {r_idx} must have {rank} columns")
        mat.append([_parse_fraction(x) for x in row])
    return mat


def _lcm_den(mat: list[list[Fraction]]) -> int:
    lcm_val = 1
    for row in mat:
        for val in row:
            lcm_val = math.lcm(lcm_val, val.denominator)
    return lcm_val


def _scale_to_int(mat: list[list[Fraction]], scale: int) -> list[list[int]]:
    return [[(val.numerator * (scale // val.denominator)) for val in row] for row in mat]


def _safe_frac_str(val: Fraction, max_digits: int = 128) -> str:
    try:
        s = str(val)
        if len(s) <= max_digits:
            return s
        return f"{s[:max_digits]}...({len(s)} chars)"
    except ValueError:
        n_bits = val.numerator.bit_length()
        d_bits = val.denominator.bit_length()
        sign = "-" if val.numerator < 0 else ""
        return f"{sign}[exact_fraction num_bits={n_bits} den_bits={d_bits}]"


class B6LowRankTensorEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b6-low-rank-tensor",
        bottleneck_id="B6",
        title="Exact Low-Rank Bilinear Matrix Multiplication Tensors",
        title_zh="精确低秩双线性矩阵乘法张量分解",
        description=(
            "Provide zero-tolerance exact rational (U, V, W) factorizations for <3,3,3> (R<=23), "
            "<3,4,5> (R<=48), and <4,4,4> (R<=49) verified in fractions.Fraction arithmetic."
        ),
        description_zh=(
            "提交 <3,3,3> (R<=23)、<3,4,5> (R<=48) 与 <4,4,4> (R<=49) 的精确有理数张量分解 (U, V, W)，"
            "以零误差有理数缩并严格校验。"
        ),
        track="track_a_exact",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=30.0, memory_mb=512, max_rank=120),
        api_signature=TaskApiSignature(
            functions=["openrsi.tensor_decomp.v1"],
            entrypoint_module="decomp.json",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="total_rank",
            direction="min",
            pass_threshold=120.0,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id=None,
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        t0 = time.monotonic()
        try:
            payload = json.loads(envelope.code, parse_float=_reject_float, parse_constant=_reject_float)
        except Exception as exc:
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="EXACT_MISMATCH",
                primary_score=999.0,
                metrics={},
                budget_report={"rank": 0, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics=f"Tensor JSON/float parse rejected: {exc}",
            )

        if not isinstance(payload, dict):
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="SCHEMA_INVALID",
                primary_score=999.0,
                metrics={},
                budget_report={"rank": 0, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics="Top-level payload must be a JSON object",
            )

        ranks: dict[str, int] = {}
        entries_checked = 0

        for key, (a, b, c), r_max in _REQUIRED_SHAPES:
            block = payload.get(key)
            if not isinstance(block, dict):
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code="SCHEMA_INVALID",
                    primary_score=999.0,
                    metrics={},
                    budget_report={"rank": sum(ranks.values()), "runtime_ms": (time.monotonic() - t0) * 1000.0},
                    diagnostics=f"Missing required tensor shape '{key}'",
                )

            rank = block.get("rank")
            if isinstance(rank, bool) or not isinstance(rank, int) or rank < 1:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code="SCHEMA_INVALID",
                    primary_score=999.0,
                    metrics={},
                    budget_report={"rank": sum(ranks.values()), "runtime_ms": (time.monotonic() - t0) * 1000.0},
                    diagnostics=f"Invalid rank for '{key}': {rank!r}",
                )
            if rank > r_max:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code="BUDGET_EXCEEDED",
                    primary_score=float(rank),
                    metrics={"rank_exceeded": rank},
                    budget_report={"rank": rank, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                    diagnostics=f"Shape '{key}' rank {rank} exceeds max_rank={r_max}",
                    counterexample={"shape": key, "rank": rank, "max_rank": r_max},
                )

            try:
                u_mat = _parse_matrix(block.get("U"), a * b, rank, f"{key}.U")
                v_mat = _parse_matrix(block.get("V"), b * c, rank, f"{key}.V")
                w_mat = _parse_matrix(block.get("W"), a * c, rank, f"{key}.W")
            except Exception as exc:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code="SCHEMA_INVALID",
                    primary_score=999.0,
                    metrics={},
                    budget_report={"rank": rank, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                    diagnostics=f"Matrix parsing error for '{key}': {exc}",
                )

            ranks[key] = rank
            du = _lcm_den(u_mat)
            dv = _lcm_den(v_mat)
            dw = _lcm_den(w_mat)
            d_prod = du * dv * dw
            u_int = _scale_to_int(u_mat, du)
            v_int = _scale_to_int(v_mat, dv)
            w_int = _scale_to_int(w_mat, dw)

            # Exact arbitrary-precision integer contraction (isomorphic to Fraction)
            for i in range(a):
                for j in range(b):
                    u_row = u_int[i * b + j]
                    for j2 in range(b):
                        for k in range(c):
                            v_row = v_int[j2 * c + k]
                            uv_row = [u_row[r] * v_row[r] for r in range(rank)]
                            for i2 in range(a):
                                for k2 in range(c):
                                    w_row = w_int[i2 * c + k2]
                                    acc = 0
                                    for r in range(rank):
                                        acc += uv_row[r] * w_row[r]
                                    expected = d_prod if (i == i2 and j == j2 and k == k2) else 0
                                    entries_checked += 1
                                    if acc != expected:
                                        got_frac = Fraction(acc, d_prod)
                                        exp_frac = Fraction(expected, d_prod)
                                        return self.make_result(
                                            envelope,
                                            ctx,
                                            passed=False,
                                            failure_code="EXACT_MISMATCH",
                                            primary_score=float(sum(ranks.values())),
                                            metrics={"entries_checked": entries_checked},
                                            budget_report={
                                                "rank": sum(ranks.values()),
                                                "runtime_ms": (time.monotonic() - t0) * 1000.0,
                                            },
                                            diagnostics=(
                                                f"Exact mismatch on {key} at "
                                                f"(i={i},j={j},j'={j2},k={k},i'={i2},k'={k2}): "
                                                f"got {_safe_frac_str(got_frac)}, expected {_safe_frac_str(exp_frac)}"
                                            ),
                                            counterexample={
                                                "shape": key,
                                                "index": [i, j, j2, k, i2, k2],
                                                "got": _safe_frac_str(got_frac),
                                                "expected": _safe_frac_str(exp_frac),
                                            },
                                        )

        total_rank = ranks["3,3,3"] + ranks["3,4,5"] + ranks["4,4,4"]
        runtime_ms = (time.monotonic() - t0) * 1000.0
        return self.make_result(
            envelope,
            ctx,
            passed=True,
            failure_code="NONE",
            primary_score=float(total_rank),
            metrics={
                "rank_333": ranks["3,3,3"],
                "rank_345": ranks["3,4,5"],
                "rank_444": ranks["4,4,4"],
                "total_rank": total_rank,
                "entries_checked": entries_checked,
                "exact_mismatches": 0,
            },
            budget_report={"rank": total_rank, "runtime_ms": runtime_ms},
            diagnostics=(
                f"Exact rational contraction verified: <3,3,3>={ranks['3,3,3']}, "
                f"<3,4,5>={ranks['3,4,5']}, <4,4,4>={ranks['4,4,4']} "
                f"(total={total_rank}, entries_checked={entries_checked}, mismatches=0)"
            ),
        )
