"""Seed the Day-1 OpenRSI ledger using genuine M1 verifier evaluations of all 10 Day-1 baselines."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
VERIFIER_DIR = ROOT_DIR / "verifier"
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

from openrsi_verifier.baselines import BASELINE_FILES, get_baseline_code
from openrsi_verifier.engine import verify_submission
from openrsi_verifier.models import SubmissionEnvelope
from openrsi_verifier.tasks.registry import list_task_specs

from scripts.ci.common import (
    canonical_sha256,
    get_git_short_sha,
    recompute_status_doc,
    utc_now_iso,
    write_json_atomic,
)
from scripts.ci.publish_verdict import (
    project_resource_footprint,
    recompute_task_leaderboard,
    update_bottleneck_summaries,
)
from scripts.validate_schemas import validate_all

BOTTLENECK_DEFS: list[dict[str, Any]] = [
    {
        "id": "B1",
        "title": "1M+ Context & Memory Wall",
        "title_zh": "百万级上下文与内存墙",
        "description": "Sub-linear KV compression, O(1) state associative recall, sparse block routing, and formal S^3 error bounds.",
        "description_zh": "亚线性 KV 压缩、O(1) 常数空间联想记忆、稀疏块路由与 S^3 球面方差形式化上界。",
        "spearhead": True,
        "target_metric": "2-bit KV r>=0.90 | O(1) recall>=0.88 | <=1% blocks recall>=0.85 | var<=0.25",
        "sota_summary": "Pending Day-1 seed",
        "task_ids": [],
        "progress_pct": 0.0,
    },
    {
        "id": "B2",
        "title": "Continual Learning Without Catastrophic Forgetting",
        "title_zh": "无灾难性遗忘的持续学习",
        "description": "Bounded-memory online task adaptation across sequential distributions without forgetting prior skills.",
        "description_zh": "在严格受限辅助记忆与更新步数下的跨任务持续适应。",
        "spearhead": False,
        "target_metric": "continual_score >= 0.80 within <=42,112 B & <=40 steps/task",
        "sota_summary": "Pending Day-1 seed",
        "task_ids": [],
        "progress_pct": 0.0,
    },
    {
        "id": "B3",
        "title": "Deep Multi-Step Reasoning Loop",
        "title_zh": "深层多步推理循环",
        "description": "Long-horizon discrete algorithmic reasoning within bounded host step_oracle iterations.",
        "description_zh": "受限 step_oracle 步数预算下的长程离散推理求解。",
        "spearhead": False,
        "target_metric": "solve_rate >= 0.90 within <=48 step_oracle iters",
        "sota_summary": "Pending Day-1 seed",
        "task_ids": [],
        "progress_pct": 0.0,
    },
    {
        "id": "B4",
        "title": "Sample-Efficient Optimization",
        "title_zh": "高样本效率优化器",
        "description": "Ill-conditioned non-convex optimization under an exact 80-call gradient oracle cap.",
        "description_zh": "严格 80 次梯度预言机调用上限下的病态非凸优化。",
        "spearhead": False,
        "target_metric": "worst_rel_gap <= 1e-4 within <=80 grad_oracle calls",
        "sota_summary": "Pending Day-1 seed",
        "task_ids": [],
        "progress_pct": 0.0,
    },
    {
        "id": "B5",
        "title": "64x Length Extrapolation",
        "title_zh": "64倍长度外推",
        "description": "Fit sequence models on L<=16 and generalize up to L=1024 within a 32 KB parameter budget.",
        "description_zh": "在 L<=16 上拟合并在 32 KB 参数预算内零衰减外推至 L=1024。",
        "spearhead": False,
        "target_metric": "min_extrap_accuracy >= 0.95 up to L=1024",
        "sota_summary": "Pending Day-1 seed",
        "task_ids": [],
        "progress_pct": 0.0,
    },
    {
        "id": "B6",
        "title": "Exact Low-Rank Matrix Multiplication Tensors",
        "title_zh": "精确低秩矩阵乘法张量分解",
        "description": "Exact rational bilinear decompositions for <3,3,3>, <3,4,5>, and <4,4,4> matrix multiplication.",
        "description_zh": "<3,3,3>、<3,4,5> 与 <4,4,4> 矩阵乘法的零误差有理数低秩分解。",
        "spearhead": False,
        "target_metric": "total_rank <= 120 exact rational",
        "sota_summary": "Pending Day-1 seed",
        "task_ids": [],
        "progress_pct": 0.0,
    },
]

DAY1_DAG_EDGES: list[dict[str, str]] = [
    {"source": "b1-theory-error-bound", "target": "b1-theory-error-bound-lean", "relation": "companion"},
    {"source": "b1-theory-error-bound", "target": "b1-kv-quant-2bit", "relation": "informs"},
    {"source": "b1-kv-quant-2bit", "target": "b1-sparse-routing", "relation": "informs"},
    {"source": "b1-o1-assoc-recall", "target": "b5-length-extrapolation", "relation": "informs"},
    {"source": "b1-sparse-routing", "target": "b3-deep-reasoning-loop", "relation": "informs"},
    {"source": "b4-sample-efficient-opt", "target": "b2-continual-update", "relation": "informs"},
    {"source": "b6-low-rank-tensor", "target": "b1-o1-assoc-recall", "relation": "informs"},
]


def _ensure_lean_on_path() -> None:
    if shutil.which("lean"):
        return
    win_lean = Path(r"C:\lean4\elan\bin")
    if (win_lean / "lean.exe").is_file():
        os.environ["PATH"] = str(win_lean) + os.pathsep + os.environ.get("PATH", "")
        os.environ.setdefault("OPENRSI_LEAN_BIN", str(win_lean / "lean.exe"))


def seed_day1_ledger(root: Path) -> None:
    _ensure_lean_on_path()
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    os.environ.setdefault("MKL_NUM_THREADS", "1")
    os.environ.setdefault("PYTHONHASHSEED", "0")

    now_iso = utc_now_iso()
    data_dir = root / "data"
    reg_dir = root / "registry"
    sub_dir = root / "submissions"

    # 1. Mirror Spec.lean & Spec.lean.sha256 into registry/specs/b1-theory-error-bound-lean/
    src_spec_dir = root / "verifier" / "openrsi_verifier" / "specs" / "b1_theory_error_bound"
    dst_spec_dir = reg_dir / "specs" / "b1-theory-error-bound-lean"
    dst_spec_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_spec_dir / "Spec.lean", dst_spec_dir / "Spec.lean")
    shutil.copy2(src_spec_dir / "Spec.lean.sha256", dst_spec_dir / "Spec.lean.sha256")
    (reg_dir / "critiques").mkdir(parents=True, exist_ok=True)
    (reg_dir / "decompositions").mkdir(parents=True, exist_ok=True)
    (reg_dir / "submissions").mkdir(parents=True, exist_ok=True)

    specs = list_task_specs()
    bn_map = {b["id"]: {**b, "task_ids": []} for b in BOTTLENECK_DEFS}

    tasks_list: list[dict[str, Any]] = []
    dag_nodes: list[dict[str, Any]] = []
    for spec in specs:
        d = spec.model_dump(mode="json")
        d["status"] = "open"
        tasks_list.append(d)
        if spec.bottleneck_id in bn_map:
            bn_map[spec.bottleneck_id]["task_ids"].append(spec.task_id)
        dag_nodes.append(
            {
                "id": spec.task_id,
                "task_id": spec.task_id,
                "bottleneck_id": spec.bottleneck_id,
                "label": spec.title,
                "label_zh": spec.title_zh,
                "status": "open",
                "track": spec.track,
                "sota_score": None,
                "artifact_addr": None,
            }
        )

    tasks_by_id = {t["task_id"]: t for t in tasks_list}
    dag_nodes_by_id = {n["id"]: n for n in dag_nodes}

    artifacts_list: list[dict[str, Any]] = []
    lb_entries: list[dict[str, Any]] = []
    recent_list: list[dict[str, Any]] = []
    leaderboard_doc: dict[str, Any] = {
        "schema_version": "openrsi.leaderboard.v1",
        "updated_at": now_iso,
        "entries": lb_entries,
        "pareto_frontiers": {},
    }
    artifacts_doc: dict[str, Any] = {
        "schema_version": "openrsi.artifacts.v1",
        "updated_at": now_iso,
        "artifacts": artifacts_list,
    }

    # 2. Genuinely evaluate every Day-1 baseline via openrsi_verifier.engine.verify_submission
    for spec in specs:
        tid = spec.task_id
        code = get_baseline_code(tid)
        baseline_fname = BASELINE_FILES[tid]
        baseline_out = sub_dir / tid / "day1-baseline" / baseline_fname
        baseline_out.parent.mkdir(parents=True, exist_ok=True)
        baseline_out.write_text(code, encoding="utf-8", newline="\n")

        submission_id = f"day1-{tid}-0001"
        envelope = SubmissionEnvelope.from_code(
            submission_id=submission_id,
            task_id=tid,
            track=spec.track,
            contributor_id=0,
            contributor_login="openrsi-baseline",
            source_channel="local_cli",
            code=code,
            issue_number=None,
            parent_artifact_addr=None,
        )
        print(f"[seed] Verifying {tid} ({spec.track})...", flush=True)
        verdict = verify_submission(envelope, sandbox="auto")
        if not verdict.passed:
            raise RuntimeError(
                f"Day-1 baseline failed verification for {tid}: {verdict.failure_code} — {verdict.sanitized_diagnostics}"
            )
        verdict_dict = verdict.model_dump(mode="json")
        verdict_sha256 = canonical_sha256(verdict_dict)
        artifact_addr = f"[[rsi:{tid}:0001]]"
        reg_rel_path = f"registry/artifacts/{tid}/rsi-{tid}-0001.json"

        art_record = {
            "artifact_addr": artifact_addr,
            "task_id": tid,
            "submission_id": submission_id,
            "contributor_id": 0,
            "contributor_login": "openrsi-baseline",
            "parent_addr": None,
            "code_sha256": verdict_dict["code_sha256"],
            "spec_sha256": verdict_dict["spec_sha256"],
            "verdict_sha256": verdict_sha256,
            "primary_score": float(verdict_dict["primary_score"]),
            "metrics": dict(verdict_dict["metrics"]),
            "registry_path": reg_rel_path,
            "created_at": now_iso,
            "falsified": False,
            "critique_ids": [],
        }
        write_json_atomic(
            root / reg_rel_path,
            {
                **art_record,
                "track": spec.track,
                "source_channel": "local_cli",
                "budget_report": dict(verdict_dict["budget_report"]),
                "seed_commitment": verdict_dict["seed_commitment"],
                "sandbox_tier": verdict_dict["sandbox_tier"],
                "code": code,
            },
        )
        write_json_atomic(
            reg_dir / "submissions" / f"{submission_id}.json",
            {
                "submission_id": submission_id,
                "task_id": tid,
                "track": spec.track,
                "contributor_id": 0,
                "contributor_login": "openrsi-baseline",
                "source_channel": "local_cli",
                "issue_number": None,
                "parent_artifact_addr": None,
                "code_sha256": verdict_dict["code_sha256"],
                "artifact_addr": artifact_addr,
                "verdict": verdict_dict,
                "recorded_at": now_iso,
            },
        )

        artifacts_list.append(art_record)
        lb_entries.append(
            {
                "task_id": tid,
                "artifact_addr": artifact_addr,
                "submission_id": submission_id,
                "contributor_id": 0,
                "contributor_login": "openrsi-baseline",
                "track": spec.track,
                "primary_score": float(verdict_dict["primary_score"]),
                "secondary_metrics": dict(verdict_dict["metrics"]),
                "resource_footprint": project_resource_footprint(verdict_dict["budget_report"]),
                "is_sota": True,
                "is_pareto": True,
                "verified_at": verdict_dict["verified_at"],
            }
        )
        sota_score, sota_addr = recompute_task_leaderboard(leaderboard_doc, artifacts_doc, tasks_by_id, tid)
        tasks_by_id[tid]["metrics"]["sota_value"] = sota_score
        dag_nodes_by_id[tid]["sota_score"] = sota_score
        dag_nodes_by_id[tid]["artifact_addr"] = sota_addr
        recent_list.insert(
            0,
            {
                "submission_id": submission_id,
                "task_id": tid,
                "contributor_id": 0,
                "contributor_login": "openrsi-baseline",
                "track": spec.track,
                "source_channel": "local_cli",
                "passed": True,
                "failure_code": "NONE",
                "primary_score": float(verdict_dict["primary_score"]),
                "artifact_addr": artifact_addr,
                "sandbox_tier": verdict_dict["sandbox_tier"],
                "verified_at": verdict_dict["verified_at"],
            },
        )
        print(f"  -> PASS {artifact_addr} score={verdict_dict['primary_score']} ({verdict_dict['sandbox_tier']})", flush=True)

    tasks_doc = {"schema_version": "openrsi.tasks.v1", "updated_at": now_iso, "tasks": tasks_list}
    dag_doc = {"schema_version": "openrsi.dag.v1", "updated_at": now_iso, "nodes": dag_nodes, "edges": DAY1_DAG_EDGES}
    bottlenecks_doc = {"schema_version": "openrsi.bottlenecks.v1", "updated_at": now_iso, "bottlenecks": list(bn_map.values())}
    update_bottleneck_summaries(bottlenecks_doc, tasks_doc, artifacts_doc)

    leases_doc = {
        "schema_version": "openrsi.leases.v1",
        "updated_at": now_iso,
        "default_ttl_hours": 24,
        "max_renewals": 3,
        "leases": [],
    }
    graveyard_doc = {"schema_version": "openrsi.graveyard.v1", "updated_at": now_iso, "entries": []}
    recent_doc = {"schema_version": "openrsi.submissions_recent.v1", "updated_at": now_iso, "submissions": recent_list[:100]}
    status_seed = {
        "schema_version": "openrsi.status.v1",
        "updated_at": now_iso,
        "ledger_commit": get_git_short_sha(root),
        "platform_mode": "github_native",
        "counts": {
            "bottlenecks": len(bottlenecks_doc["bottlenecks"]),
            "tasks_total": len(tasks_list),
            "tasks_open": sum(1 for t in tasks_list if t["status"] == "open"),
            "active_leases": 0,
            "verified_artifacts": len(artifacts_list),
            "graveyard_entries": 0,
            "critiques": 0,
        },
        "verifier_versions": {
            "kernel": "0.1.0",
            "sandbox_image": "openrsi-sandbox:py312",
            "lean_toolchain": "v4.36.0",
        },
    }

    write_json_atomic(data_dir / "bottlenecks.json", bottlenecks_doc)
    write_json_atomic(data_dir / "dag.json", dag_doc)
    write_json_atomic(data_dir / "tasks.json", tasks_doc)
    write_json_atomic(data_dir / "leases.json", leases_doc)
    write_json_atomic(data_dir / "leaderboard.json", leaderboard_doc)
    write_json_atomic(data_dir / "artifacts.json", artifacts_doc)
    write_json_atomic(data_dir / "graveyard.json", graveyard_doc)
    write_json_atomic(data_dir / "submissions_recent.json", recent_doc)
    write_json_atomic(data_dir / "status.json", status_seed)

    status_final = recompute_status_doc(root, now_iso=now_iso, ledger_commit=get_git_short_sha(root))
    write_json_atomic(data_dir / "status.json", status_final)

    errs = validate_all(root)
    if errs:
        raise RuntimeError("Seeded ledger failed validate_all:\n" + "\n".join(errs))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seed OpenRSI Day-1 ledger with verified baselines")
    parser.add_argument("--root", default=None, help="Optional repository root path")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if args.root else ROOT_DIR
    seed_day1_ledger(root)
    print("Day-1 ledger seeding & validation COMPLETE.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
