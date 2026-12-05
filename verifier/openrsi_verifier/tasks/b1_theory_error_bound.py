"""Evaluator for b1-theory-error-bound: exact rational S^3 polytope variance certificate."""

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
    "task_id": "b1-theory-error-bound",
    "schema": "openrsi.s3_certificate.v1",
    "max_k": 256,
    "target_c2": "3/4",
    "target_variance": "1/4",
    "max_depth": 24,
    "max_nodes": 4096,
}

_TARGET_C2 = Fraction(3, 4)


def _reject_float(token: str) -> Any:
    raise ValueError(f"Floating-point literal forbidden in exact certificate: {token}")


def _to_fraction(val: Any) -> Fraction:
    if isinstance(val, bool) or isinstance(val, float):
        raise ValueError(f"Expected exact rational, got {type(val).__name__}")
    if isinstance(val, int):
        return Fraction(val, 1)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            raise ValueError("Empty rational string")
        return Fraction(s)
    if isinstance(val, list) and len(val) == 2:
        num, den = val
        if isinstance(num, bool) or isinstance(den, bool):
            raise ValueError("Bool not allowed in rational pair")
        if not isinstance(num, int) or not isinstance(den, int) or den == 0:
            raise ValueError(f"Invalid rational pair: {val!r}")
        return Fraction(num, den)
    raise ValueError(f"Unsupported rational encoding: {val!r}")


def _to_vec4(raw: Any) -> tuple[Fraction, Fraction, Fraction, Fraction]:
    if not isinstance(raw, list) or len(raw) != 4:
        raise ValueError("Expected 4D vector")
    return (
        _to_fraction(raw[0]),
        _to_fraction(raw[1]),
        _to_fraction(raw[2]),
        _to_fraction(raw[3]),
    )


def _dot4(a: tuple[Fraction, ...], b: tuple[Fraction, ...]) -> Fraction:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2] + a[3] * b[3]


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


def _safe_frac_float(val: Fraction, overflow_fallback: float = 1e300) -> float:
    try:
        fv = float(val)
        return fv if math.isfinite(fv) else (overflow_fallback if val >= 0 else -overflow_fallback)
    except OverflowError:
        return overflow_fallback if val >= 0 else -overflow_fallback


class B1TheoryErrorBoundEvaluator(TaskEvaluator):
    spec = TaskSpec(
        task_id="b1-theory-error-bound",
        bottleneck_id="B1",
        title="Exact Rational S^3 Polytope Variance Certificate (K <= 256)",
        title_zh="有理数 S^3 多面体覆盖方差证书 (K <= 256)",
        description=(
            "Provide an exact rational codebook of K <= 256 unit vectors on S^3 and a Farkas-certified "
            "cone partition tree proving worst-case directional variance 1 - c^2 <= 0.25."
        ),
        description_zh=(
            "给出包含 K <= 256 个 S^3 有理单位向量的码本及 Farkas 对偶锥剖分树，"
            "以零误差有理算术严格证明方向残差方差 1 - c^2 <= 0.25。"
        ),
        track="track_a_exact",
        claim_mode="exclusive_lease",
        arena_fallback=True,
        budget=TaskBudget(time_limit_s=30.0, memory_mb=512, max_k=256),
        api_signature=TaskApiSignature(
            functions=["openrsi.s3_certificate.v1"],
            entrypoint_module="certificate.json",
        ),
        metrics=TaskMetricsSpec(
            primary_metric="certified_variance",
            direction="min",
            pass_threshold=0.25,
            sota_value=None,
        ),
        spec_sha256=compute_spec_sha256(_PARAMS),
        companion_task_id="b1-theory-error-bound-lean",
        parent_artifact_addr=None,
    )

    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        t0 = time.monotonic()
        try:
            cert = json.loads(envelope.code, parse_float=_reject_float, parse_constant=_reject_float)
        except Exception as exc:
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="EXACT_MISMATCH",
                primary_score=1.0,
                metrics={},
                budget_report={"k": 0, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics=f"Certificate JSON/float rejection: {exc}",
            )

        if not isinstance(cert, dict) or cert.get("schema") != "openrsi.s3_certificate.v1":
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="SCHEMA_INVALID",
                primary_score=1.0,
                metrics={},
                budget_report={"k": 0, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics="Invalid or missing schema=='openrsi.s3_certificate.v1'",
            )

        symmetry = cert.get("symmetry")
        if symmetry not in ("full_B4", "none"):
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="SCHEMA_INVALID",
                primary_score=1.0,
                metrics={},
                budget_report={"k": 0, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics="symmetry must be 'full_B4' or 'none'",
            )

        raw_cb = cert.get("codebook")
        if not isinstance(raw_cb, list) or len(raw_cb) == 0:
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="SCHEMA_INVALID",
                primary_score=1.0,
                metrics={},
                budget_report={"k": 0, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics="codebook must be a non-empty list",
            )

        k_count = len(raw_cb)
        if k_count > 256:
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="BUDGET_EXCEEDED",
                primary_score=1.0,
                metrics={"k": k_count},
                budget_report={"k": k_count, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics=f"Codebook size K={k_count} exceeds max_k=256",
            )

        codebook: list[tuple[Fraction, Fraction, Fraction, Fraction]] = []
        try:
            for idx, item in enumerate(raw_cb):
                vec = _to_vec4(item)
                if _dot4(vec, vec) != Fraction(1):
                    return self.make_result(
                        envelope,
                        ctx,
                        passed=False,
                        failure_code="EXACT_MISMATCH",
                        primary_score=1.0,
                        metrics={"k": k_count},
                        budget_report={"k": k_count, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                        diagnostics=f"Codebook vector {idx} is not unit norm on S^3",
                        counterexample={"codebook_index": idx, "norm_sq": _safe_frac_str(_dot4(vec, vec))},
                    )
                codebook.append(vec)
        except Exception as exc:
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="EXACT_MISMATCH",
                primary_score=1.0,
                metrics={"k": k_count},
                budget_report={"k": k_count, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics=f"Invalid codebook vector: {exc}",
            )

        if symmetry == "full_B4":
            cb_set = set(codebook)
            for idx, v in enumerate(codebook):
                for pos in range(4):
                    flipped = list(v)
                    flipped[pos] = -flipped[pos]
                    ft = tuple(flipped)
                    neg_ft = tuple(-x for x in ft)
                    if ft not in cb_set and neg_ft not in cb_set:
                        return self.make_result(
                            envelope,
                            ctx,
                            passed=False,
                            failure_code="EXACT_MISMATCH",
                            primary_score=1.0,
                            metrics={"k": k_count},
                            budget_report={"k": k_count, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                            diagnostics=f"Codebook fails B4 sign-flip closure at index {idx}, axis {pos}",
                        )
                for pos in range(3):
                    swapped = list(v)
                    swapped[pos], swapped[pos + 1] = swapped[pos + 1], swapped[pos]
                    st = tuple(swapped)
                    neg_st = tuple(-x for x in st)
                    if st not in cb_set and neg_st not in cb_set:
                        return self.make_result(
                            envelope,
                            ctx,
                            passed=False,
                            failure_code="EXACT_MISMATCH",
                            primary_score=1.0,
                            metrics={"k": k_count},
                            budget_report={"k": k_count, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                            diagnostics=f"Codebook fails B4 adjacent-swap closure at index {idx}, pos {pos}",
                        )

        tree = cert.get("tree")
        if not isinstance(tree, dict):
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="SCHEMA_INVALID",
                primary_score=1.0,
                metrics={"k": k_count},
                budget_report={"k": k_count, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics="Missing 'tree' object",
            )

        a_root: list[tuple[Fraction, Fraction, Fraction, Fraction]]
        if symmetry == "full_B4":
            a_root = [
                (Fraction(1), Fraction(-1), Fraction(0), Fraction(0)),
                (Fraction(0), Fraction(1), Fraction(-1), Fraction(0)),
                (Fraction(0), Fraction(0), Fraction(1), Fraction(-1)),
                (Fraction(0), Fraction(0), Fraction(0), Fraction(1)),
            ]
        else:
            a_root = []

        node_count = 0
        leaf_count = 0
        max_depth_seen = 0
        c2_certified_min: Fraction | None = None

        def _fail_exact(msg: str, ce: dict[str, Any] | None = None) -> VerificationResult:
            return self.make_result(
                envelope,
                ctx,
                passed=False,
                failure_code="EXACT_MISMATCH",
                primary_score=1.0,
                metrics={"k": k_count, "leaves": leaf_count},
                budget_report={"k": k_count, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                diagnostics=msg,
                counterexample=ce,
            )

        stack: list[tuple[dict[str, Any], list[tuple[Fraction, Fraction, Fraction, Fraction]], int]] = [
            (tree, a_root, 0)
        ]

        while stack:
            node, a_mat, depth = stack.pop()
            node_count += 1
            if depth > max_depth_seen:
                max_depth_seen = depth
            if depth > 24 or node_count > 4096:
                return self.make_result(
                    envelope,
                    ctx,
                    passed=False,
                    failure_code="BUDGET_EXCEEDED",
                    primary_score=1.0,
                    metrics={"k": k_count, "nodes": node_count},
                    budget_report={"k": k_count, "runtime_ms": (time.monotonic() - t0) * 1000.0},
                    diagnostics=f"Tree exceeds depth=24 or nodes=4096 (depth={depth}, nodes={node_count})",
                )
            if not isinstance(node, dict):
                return _fail_exact("Tree node must be an object")

            if "normal" in node:
                if "left" not in node or "right" not in node:
                    return _fail_exact("Internal tree node must have 'left' and 'right'")
                try:
                    normal = _to_vec4(node["normal"])
                except Exception as exc:
                    return _fail_exact(f"Invalid split normal: {exc}")
                if _dot4(normal, normal) == 0:
                    return _fail_exact("Split normal cannot be zero vector")
                neg_normal = (-normal[0], -normal[1], -normal[2], -normal[3])
                stack.append((node["right"], a_mat + [neg_normal], depth + 1))
                stack.append((node["left"], a_mat + [normal], depth + 1))
            else:
                leaf_count += 1
                cw_idx = node.get("codeword_index")
                if isinstance(cw_idx, bool) or not isinstance(cw_idx, int) or not (0 <= cw_idx < k_count):
                    return _fail_exact(f"Invalid leaf codeword_index: {cw_idx!r}")
                v = codebook[cw_idx]

                raw_rays = node.get("rays")
                if not isinstance(raw_rays, list) or len(raw_rays) != 4:
                    return _fail_exact(f"Leaf {leaf_count}: 'rays' must contain 4 vectors")
                try:
                    rays = [_to_vec4(r) for r in raw_rays]
                except Exception as exc:
                    return _fail_exact(f"Leaf {leaf_count}: invalid ray vector: {exc}")
                for a_idx, r in enumerate(rays):
                    if _dot4(r, r) <= 0:
                        return _fail_exact(f"Leaf {leaf_count}: ray {a_idx} is zero")

                m_rows = len(a_mat)
                raw_dual = node.get("farkas_dual")
                if not isinstance(raw_dual, list) or len(raw_dual) != 4:
                    return _fail_exact(f"Leaf {leaf_count}: 'farkas_dual' must have 4 rows")
                dual: list[list[Fraction]] = []
                try:
                    for row_idx, raw_row in enumerate(raw_dual):
                        if not isinstance(raw_row, list) or len(raw_row) != m_rows:
                            return _fail_exact(
                                f"Leaf {leaf_count}: farkas_dual row {row_idx} len != {m_rows}"
                            )
                        row_f = [_to_fraction(x) for x in raw_row]
                        if any(x < 0 for x in row_f):
                            return _fail_exact(
                                f"Leaf {leaf_count}: negative entry in farkas_dual row {row_idx}",
                                {"leaf": leaf_count, "row": row_idx},
                            )
                        dual.append(row_f)
                except Exception as exc:
                    return _fail_exact(f"Leaf {leaf_count}: invalid farkas_dual: {exc}")

                # Check (Lambda * A_leaf) * R == I_4
                # First compute B = Lambda * A_leaf (shape 4 x 4)
                b_mat: list[list[Fraction]] = []
                for a_idx in range(4):
                    b_row = [Fraction(0)] * 4
                    for j_idx in range(m_rows):
                        lam = dual[a_idx][j_idx]
                        if lam != 0:
                            a_row = a_mat[j_idx]
                            for coord in range(4):
                                b_row[coord] += lam * a_row[coord]
                    b_mat.append(b_row)

                # Multiply B (4x4) by R (columns are rays[0..3])
                for a_idx in range(4):
                    for col_idx in range(4):
                        val = (
                            b_mat[a_idx][0] * rays[col_idx][0]
                            + b_mat[a_idx][1] * rays[col_idx][1]
                            + b_mat[a_idx][2] * rays[col_idx][2]
                            + b_mat[a_idx][3] * rays[col_idx][3]
                        )
                        expected = Fraction(1) if a_idx == col_idx else Fraction(0)
                        if val != expected:
                            return _fail_exact(
                                f"Leaf {leaf_count}: Farkas identity (Lambda*A)*R != I_4 at ({a_idx},{col_idx})",
                                {"leaf": leaf_count, "pos": [a_idx, col_idx], "got": _safe_frac_str(val)},
                            )

                # Check <v, r_a> >= 0 and Gram matrix M_{ab} >= 0 for c^2 = 3/4
                v_dots = [_dot4(v, r) for r in rays]
                for a_idx, dv in enumerate(v_dots):
                    if dv < 0:
                        return _fail_exact(
                            f"Leaf {leaf_count}: negative <v, r_{a_idx}>={_safe_frac_str(dv)}",
                            {"leaf": leaf_count, "ray": a_idx},
                        )

                v_norm2 = _dot4(v, v)
                for a_idx in range(4):
                    for b_idx in range(a_idx, 4):
                        r_dot = _dot4(rays[a_idx], rays[b_idx])
                        lhs = 4 * v_dots[a_idx] * v_dots[b_idx]
                        rhs = 3 * v_norm2 * r_dot
                        if lhs < rhs:
                            return _fail_exact(
                                f"Leaf {leaf_count}: Gram entry M[{a_idx},{b_idx}] < 0",
                                {"leaf": leaf_count, "pair": [a_idx, b_idx]},
                            )
                        if r_dot > 0:
                            ratio = (v_dots[a_idx] * v_dots[b_idx]) / (v_norm2 * r_dot)
                            if c2_certified_min is None or ratio < c2_certified_min:
                                c2_certified_min = ratio

        assert c2_certified_min is not None
        certified_var = _safe_frac_float(Fraction(1) - c2_certified_min)
        passed = c2_certified_min >= _TARGET_C2
        runtime_ms = (time.monotonic() - t0) * 1000.0
        return self.make_result(
            envelope,
            ctx,
            passed=passed,
            failure_code="NONE" if passed else "EXACT_MISMATCH",
            primary_score=certified_var,
            metrics={
                "k": k_count,
                "leaves": leaf_count,
                "max_depth": max_depth_seen,
                "certified_c2": _safe_frac_float(c2_certified_min),
                "certified_variance": certified_var,
            },
            budget_report={"k": k_count, "runtime_ms": runtime_ms},
            diagnostics=(
                f"Exact S^3 certificate verified: K={k_count}, leaves={leaf_count}, "
                f"depth={max_depth_seen}, c^2={_safe_frac_str(c2_certified_min)} (>= 3/4), variance={certified_var:.6f}"
            ),
        )
