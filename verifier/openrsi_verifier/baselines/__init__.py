"""Genuine cheat-free Day-1 baseline solutions for all 10 OpenRSI tasks."""

from __future__ import annotations

from pathlib import Path

BASELINES_DIR = Path(__file__).resolve().parent

BASELINE_FILES: dict[str, str] = {
    "b1-kv-quant-2bit": "b1_kv_quant_2bit.py",
    "b1-o1-assoc-recall": "b1_o1_assoc_recall.py",
    "b1-sparse-routing": "b1_sparse_routing.py",
    "b1-theory-error-bound": "b1_theory_error_bound.json",
    "b1-theory-error-bound-lean": "b1_theory_error_bound_lean.lean",
    "b2-continual-update": "b2_continual_update.py",
    "b3-deep-reasoning-loop": "b3_deep_reasoning_loop.py",
    "b4-sample-efficient-opt": "b4_sample_efficient_opt.py",
    "b5-length-extrapolation": "b5_length_extrapolation.py",
    "b6-low-rank-tensor": "b6_low_rank_tensor.json",
}


def get_baseline_path(task_id: str) -> Path:
    if task_id not in BASELINE_FILES:
        raise KeyError(f"No baseline registered for task_id={task_id!r}")
    return BASELINES_DIR / BASELINE_FILES[task_id]


def get_baseline_code(task_id: str) -> str:
    return get_baseline_path(task_id).read_text(encoding="utf-8")
