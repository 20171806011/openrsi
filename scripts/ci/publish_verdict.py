"""Validate untrusted sandbox verdict.json, update ledger/registry, and publish score card."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

_ROOT_FOR_IMPORT = str(Path(__file__).resolve().parent.parent.parent)
if _ROOT_FOR_IMPORT not in sys.path:
    sys.path.insert(0, _ROOT_FOR_IMPORT)

from jsonschema import Draft202012Validator, FormatChecker

from scripts.ci.common import (
    append_step_summary,
    assert_all_finite,
    canonical_sha256,
    get_git_short_sha,
    get_repo_root,
    git_commit_and_push_with_retry,
    post_issue_comment,
    read_json,
    recompute_status_doc,
    sanitize_counterexample,
    sanitize_text,
    sha256_text,
    utc_now_iso,
    validate_ledger_snapshot,
    write_github_output,
    write_json_atomic,
)


def project_resource_footprint(budget_report: dict[str, Any]) -> dict[str, int | float]:
    rt = budget_report.get("runtime_ms", 0.0)
    if isinstance(rt, bool):
        rt = 0.0
    footprint: dict[str, int | float] = {"runtime_ms": max(0.0, float(rt))}
    for key in ("bytes", "calls", "steps"):
        val = budget_report.get(key)
        if val is not None and not isinstance(val, bool):
            ival = int(val)
            if ival >= 0:
                footprint[key] = ival
    return footprint


def _is_better(a: float, b: float, direction: str) -> bool:
    return a < b if direction == "min" else a > b


def _dominates(cand: dict[str, Any], other: dict[str, Any], direction: str) -> bool:
    c_score = float(cand["primary_score"])
    o_score = float(other["primary_score"])
    c_fp = cand["resource_footprint"]
    o_fp = other["resource_footprint"]
    c_rt = float(c_fp.get("runtime_ms", 0.0))
    o_rt = float(o_fp.get("runtime_ms", 0.0))

    better_score = c_score <= o_score if direction == "min" else c_score >= o_score
    strictly_better_score = c_score < o_score if direction == "min" else c_score > o_score
    better_rt = c_rt <= o_rt
    strictly_better_rt = c_rt < o_rt

    extra_ok = True
    strictly_extra = False
    for key in ("bytes", "calls", "steps"):
        if key in c_fp and key in o_fp:
            if int(c_fp[key]) > int(o_fp[key]):
                extra_ok = False
                break
            if int(c_fp[key]) < int(o_fp[key]):
                strictly_extra = True

    return better_score and better_rt and extra_ok and (strictly_better_score or strictly_better_rt or strictly_extra)


def recompute_task_leaderboard(
    leaderboard_doc: dict[str, Any],
    artifacts_doc: dict[str, Any],
    tasks_by_id: dict[str, dict[str, Any]],
    task_id: str,
) -> tuple[float | None, str | None]:
    falsified_addrs = {a["artifact_addr"] for a in artifacts_doc["artifacts"] if a.get("falsified")}
    direction = tasks_by_id[task_id]["metrics"]["direction"]
    task_entries = [
        e
        for e in leaderboard_doc["entries"]
        if e["task_id"] == task_id and e["artifact_addr"] not in falsified_addrs
    ]
    if not task_entries:
        leaderboard_doc["pareto_frontiers"][task_id] = []
        return None, None

    best_entry = task_entries[0]
    for e in task_entries[1:]:
        if _is_better(float(e["primary_score"]), float(best_entry["primary_score"]), direction):
            best_entry = e

    frontier_addrs: list[str] = []
    for e in task_entries:
        dominated = any(
            other is not e and _dominates(other, e, direction)
            for other in task_entries
        )
        e["is_sota"] = e["artifact_addr"] == best_entry["artifact_addr"]
        e["is_pareto"] = not dominated
        if e["is_pareto"]:
            frontier_addrs.append(e["artifact_addr"])

    leaderboard_doc["pareto_frontiers"][task_id] = frontier_addrs
    return float(best_entry["primary_score"]), best_entry["artifact_addr"]


def update_bottleneck_summaries(
    bottlenecks_doc: dict[str, Any],
    tasks_doc: dict[str, Any],
    artifacts_doc: dict[str, Any],
) -> None:
    tasks_by_id = {t["task_id"]: t for t in tasks_doc["tasks"]}
    active_task_ids_with_art = {
        a["task_id"] for a in artifacts_doc["artifacts"] if not a.get("falsified")
    }
    for bn in bottlenecks_doc["bottlenecks"]:
        tids = [tid for tid in bn["task_ids"] if tid in tasks_by_id]
        if not tids:
            bn["progress_pct"] = 0.0
            continue
        verified_count = sum(1 for tid in tids if tid in active_task_ids_with_art)
        bn["progress_pct"] = round(100.0 * verified_count / len(tids), 2)
        parts = []
        for tid in tids[:3]:
            sota = tasks_by_id[tid]["metrics"].get("sota_value")
            if sota is not None:
                parts.append(f"{tid}={sota}")
        if parts:
            bn["sota_summary"] = "; ".join(parts)


def _inline_code_safe(text: str) -> str:
    return text.replace("\r", " ").replace("\n", " ").replace("`", "'")


def format_scorecard_markdown(
    envelope: dict[str, Any],
    verdict: dict[str, Any],
    artifact_addr: str | None,
) -> str:
    status_label = "PASS" if verdict["passed"] else f"FAIL ({verdict['failure_code']})"
    lines = [
        f"### OpenRSI Verification Score Card — `{verdict['task_id']}`",
        "",
        f"- **Result**: **{status_label}**",
        f"- **Submission ID**: `{verdict['submission_id']}`",
        f"- **Track**: `{verdict['track']}` | **Sandbox**: `{verdict['sandbox_tier']}`",
        f"- **Primary Score**: `{verdict['primary_score']}`",
    ]
    if artifact_addr:
        lines.append(f"- **Artifact Address**: `{artifact_addr}`")
    lines.extend(
        [
            f"- **Code SHA-256**: `{verdict['code_sha256']}`",
            f"- **Seed Commitment**: `{verdict['seed_commitment']}`",
            "",
            "| Metric | Value |",
            "|---|---|",
        ]
    )
    for k, v in verdict.get("metrics", {}).items():
        safe_k = _inline_code_safe(sanitize_text(str(k), 64)).replace("|", "/")
        lines.append(f"| `{safe_k}` | `{v}` |")
    lines.extend(["", "| Budget Field | Value |", "|---|---|"])
    for k, v in verdict.get("budget_report", {}).items():
        safe_k = _inline_code_safe(sanitize_text(str(k), 64)).replace("|", "/")
        lines.append(f"| `{safe_k}` | `{v}` |")
    diag = _inline_code_safe(sanitize_text(verdict.get("sanitized_diagnostics", ""), 600))
    if diag:
        lines.extend(["", f"**Diagnostics**: `{diag}`"])
    return "\n".join(lines) + "\n"


def validate_envelope_and_verdict(
    root: Path,
    envelope: dict[str, Any],
    verdict: dict[str, Any],
    tasks_by_id: dict[str, dict[str, Any]],
) -> None:
    assert_all_finite(envelope, "envelope")
    assert_all_finite(verdict, "verdict")

    sub_schema = read_json(root / "schemas" / "submission.v1.schema.json", strict_finite=True)
    ver_schema = read_json(root / "schemas" / "verdict.v1.schema.json", strict_finite=True)
    Draft202012Validator(sub_schema, format_checker=FormatChecker()).validate(envelope)
    Draft202012Validator(ver_schema, format_checker=FormatChecker()).validate(verdict)

    if verdict["submission_id"] != envelope["submission_id"]:
        raise ValueError(
            f"submission_id mismatch: verdict={verdict['submission_id']!r} vs envelope={envelope['submission_id']!r}"
        )
    if verdict["task_id"] != envelope["task_id"]:
        raise ValueError(f"task_id mismatch: verdict={verdict['task_id']!r} vs envelope={envelope['task_id']!r}")
    if verdict["track"] != envelope["track"]:
        raise ValueError(f"track mismatch: verdict={verdict['track']!r} vs envelope={envelope['track']!r}")

    actual_code_sha = sha256_text(envelope["code"])
    if envelope["code_sha256"] != actual_code_sha:
        raise ValueError("envelope.code_sha256 does not match SHA-256 of envelope.code")
    if verdict["code_sha256"] != envelope["code_sha256"]:
        raise ValueError("verdict.code_sha256 does not match envelope.code_sha256")

    task_id = verdict["task_id"]
    if task_id not in tasks_by_id:
        raise ValueError(f"Unknown task_id: {task_id!r}")
    expected_spec_sha = tasks_by_id[task_id]["spec_sha256"]
    if verdict["spec_sha256"] != expected_spec_sha:
        raise ValueError(
            f"spec_sha256 mismatch for {task_id}: verdict={verdict['spec_sha256']!r} vs ledger={expected_spec_sha!r}"
        )

    if bool(verdict["passed"]) != (verdict["failure_code"] == "NONE"):
        raise ValueError("Inconsistent verdict: passed=True requires failure_code=='NONE'")

    try:
        from openrsi_verifier.models import SubmissionEnvelope, VerificationResult

        SubmissionEnvelope.model_validate(envelope)
        VerificationResult.model_validate(verdict)
    except ImportError:
        pass


def publish_verdict(
    root: Path,
    envelope: dict[str, Any],
    verdict: dict[str, Any],
    *,
    summary_only: bool = False,
) -> tuple[bool, str | None, str]:
    data_dir = root / "data"
    tasks_doc = read_json(data_dir / "tasks.json")
    tasks_by_id = {t["task_id"]: t for t in tasks_doc["tasks"]}

    validate_envelope_and_verdict(root, envelope, verdict, tasks_by_id)

    if summary_only:
        md = format_scorecard_markdown(envelope, verdict, None)
        append_step_summary(md)
        return False, None, md

    now_iso = utc_now_iso()
    task_id = verdict["task_id"]
    submission_id = verdict["submission_id"]

    artifacts_doc = read_json(data_dir / "artifacts.json")
    leaderboard_doc = read_json(data_dir / "leaderboard.json")
    graveyard_doc = read_json(data_dir / "graveyard.json")
    recent_doc = read_json(data_dir / "submissions_recent.json")
    dag_doc = read_json(data_dir / "dag.json")
    bottlenecks_doc = read_json(data_dir / "bottlenecks.json")

    sub_reg_path = root / "registry" / "submissions" / f"{submission_id}.json"
    if sub_reg_path.is_file():
        existing_sub = read_json(sub_reg_path)
        if (
            isinstance(existing_sub, dict)
            and existing_sub.get("task_id") == task_id
            and existing_sub.get("code_sha256") == verdict["code_sha256"]
        ):
            existing_addr = existing_sub.get("artifact_addr")
            md = format_scorecard_markdown(envelope, verdict, existing_addr)
            append_step_summary(md)
            return False, existing_addr, md
        raise ValueError(
            f"Duplicate submission_id {submission_id!r} conflicts with existing recorded submission"
        )

    existing_art = next(
        (a for a in artifacts_doc["artifacts"] if a.get("submission_id") == submission_id),
        None,
    )
    if existing_art is not None:
        if (
            existing_art.get("task_id") == task_id
            and existing_art.get("code_sha256") == verdict["code_sha256"]
        ):
            existing_addr = existing_art.get("artifact_addr")
            md = format_scorecard_markdown(envelope, verdict, existing_addr)
            append_step_summary(md)
            return False, existing_addr, md
        raise ValueError(
            f"Duplicate submission_id {submission_id!r} conflicts with existing artifact"
        )

    existing_gy = next(
        (g for g in graveyard_doc["entries"] if g.get("submission_id") == submission_id),
        None,
    )
    existing_recent = next(
        (s for s in recent_doc["submissions"] if s.get("submission_id") == submission_id),
        None,
    )
    if existing_gy is not None or existing_recent is not None:
        ref = existing_recent or existing_gy
        assert ref is not None
        if ref.get("task_id") == task_id:
            existing_addr = existing_recent.get("artifact_addr") if existing_recent else None
            md = format_scorecard_markdown(envelope, verdict, existing_addr)
            append_step_summary(md)
            return False, existing_addr, md
        raise ValueError(
            f"Duplicate submission_id {submission_id!r} conflicts with existing ledger entry"
        )

    artifact_addr: str | None = None
    modified_paths = ["data", "registry/submissions"]

    if verdict["passed"]:
        existing_seqs = []
        prefix = f"[[rsi:{task_id}:"
        for a in artifacts_doc["artifacts"]:
            addr = str(a["artifact_addr"])
            if addr.startswith(prefix) and addr.endswith("]]"):
                seq_str = addr[len(prefix) : -2]
                if seq_str.isdigit():
                    existing_seqs.append(int(seq_str))
        next_seq = max(existing_seqs, default=0) + 1
        seq4 = f"{next_seq:04d}"
        artifact_addr = f"[[rsi:{task_id}:{seq4}]]"
        verdict_sha256 = canonical_sha256(verdict)
        reg_rel_path = f"registry/artifacts/{task_id}/rsi-{task_id}-{seq4}.json"

        artifact_record = {
            "artifact_addr": artifact_addr,
            "task_id": task_id,
            "submission_id": submission_id,
            "contributor_id": int(envelope["contributor_id"]),
            "contributor_login": str(envelope["contributor_login"]),
            "parent_addr": envelope.get("parent_artifact_addr"),
            "code_sha256": verdict["code_sha256"],
            "spec_sha256": verdict["spec_sha256"],
            "verdict_sha256": verdict_sha256,
            "primary_score": float(verdict["primary_score"]),
            "metrics": dict(verdict["metrics"]),
            "registry_path": reg_rel_path,
            "created_at": now_iso,
            "falsified": False,
            "critique_ids": [],
        }

        artifact_bundle = {
            **artifact_record,
            "track": verdict["track"],
            "source_channel": envelope["source_channel"],
            "budget_report": dict(verdict["budget_report"]),
            "seed_commitment": verdict["seed_commitment"],
            "sandbox_tier": verdict["sandbox_tier"],
            "code": envelope["code"],
        }
        write_json_atomic(root / reg_rel_path, artifact_bundle)
        modified_paths.append(reg_rel_path)

        artifacts_doc["artifacts"].append(artifact_record)
        artifacts_doc["updated_at"] = now_iso

        footprint = project_resource_footprint(verdict.get("budget_report") or {})
        leaderboard_doc["entries"].append(
            {
                "task_id": task_id,
                "artifact_addr": artifact_addr,
                "submission_id": submission_id,
                "contributor_id": int(envelope["contributor_id"]),
                "contributor_login": str(envelope["contributor_login"]),
                "track": verdict["track"],
                "primary_score": float(verdict["primary_score"]),
                "secondary_metrics": dict(verdict["metrics"]),
                "resource_footprint": footprint,
                "is_sota": False,
                "is_pareto": False,
                "verified_at": verdict["verified_at"],
            }
        )
        leaderboard_doc["updated_at"] = now_iso
        sota_score, sota_addr = recompute_task_leaderboard(leaderboard_doc, artifacts_doc, tasks_by_id, task_id)
        tasks_by_id[task_id]["metrics"]["sota_value"] = sota_score
        tasks_doc["updated_at"] = now_iso

        for node in dag_doc["nodes"]:
            if node.get("task_id") == task_id or node.get("id") == task_id:
                node["sota_score"] = sota_score
                node["artifact_addr"] = sota_addr
        if envelope.get("parent_artifact_addr"):
            # Record fork edge if parent artifact resolves to a known task node
            parent_addr = envelope["parent_artifact_addr"]
            parent_art = next((a for a in artifacts_doc["artifacts"] if a["artifact_addr"] == parent_addr), None)
            if parent_art and parent_art["task_id"] != task_id:
                edge = {"source": parent_art["task_id"], "target": task_id, "relation": "forks"}
                if edge not in dag_doc["edges"]:
                    dag_doc["edges"].append(edge)
        dag_doc["updated_at"] = now_iso
        update_bottleneck_summaries(bottlenecks_doc, tasks_doc, artifacts_doc)
        bottlenecks_doc["updated_at"] = now_iso
    else:
        graveyard_doc["entries"].append(
            {
                "graveyard_id": f"gy-{submission_id}",
                "task_id": task_id,
                "submission_id": submission_id,
                "contributor_id": int(envelope["contributor_id"]),
                "contributor_login": str(envelope["contributor_login"]),
                "failure_code": verdict["failure_code"],
                "summary_sanitized": sanitize_text(verdict["sanitized_diagnostics"], 2000),
                "counterexample_sanitized": sanitize_counterexample(verdict.get("counterexample_sanitized")),
                "created_at": now_iso,
            }
        )
        graveyard_doc["updated_at"] = now_iso

    recent_doc["submissions"].insert(
        0,
        {
            "submission_id": submission_id,
            "task_id": task_id,
            "contributor_id": int(envelope["contributor_id"]),
            "contributor_login": str(envelope["contributor_login"]),
            "track": verdict["track"],
            "source_channel": envelope["source_channel"],
            "passed": bool(verdict["passed"]),
            "failure_code": verdict["failure_code"],
            "primary_score": float(verdict["primary_score"]),
            "artifact_addr": artifact_addr,
            "sandbox_tier": verdict["sandbox_tier"],
            "verified_at": verdict["verified_at"],
        },
    )
    recent_doc["submissions"] = recent_doc["submissions"][:100]
    recent_doc["updated_at"] = now_iso

    sub_record = {
        "submission_id": submission_id,
        "task_id": task_id,
        "track": verdict["track"],
        "contributor_id": int(envelope["contributor_id"]),
        "contributor_login": str(envelope["contributor_login"]),
        "source_channel": envelope["source_channel"],
        "issue_number": envelope.get("issue_number"),
        "parent_artifact_addr": envelope.get("parent_artifact_addr"),
        "code_sha256": verdict["code_sha256"],
        "artifact_addr": artifact_addr,
        "verdict": verdict,
        "recorded_at": now_iso,
    }
    write_json_atomic(root / "registry" / "submissions" / f"{submission_id}.json", sub_record)

    write_json_atomic(data_dir / "artifacts.json", artifacts_doc)
    write_json_atomic(data_dir / "leaderboard.json", leaderboard_doc)
    write_json_atomic(data_dir / "graveyard.json", graveyard_doc)
    write_json_atomic(data_dir / "submissions_recent.json", recent_doc)
    write_json_atomic(data_dir / "tasks.json", tasks_doc)
    write_json_atomic(data_dir / "dag.json", dag_doc)
    write_json_atomic(data_dir / "bottlenecks.json", bottlenecks_doc)

    status_doc = recompute_status_doc(root, now_iso=now_iso, ledger_commit=get_git_short_sha(root))
    write_json_atomic(data_dir / "status.json", status_doc)
    validate_ledger_snapshot(root)

    md = format_scorecard_markdown(envelope, verdict, artifact_addr)
    append_step_summary(md)
    post_issue_comment(envelope.get("issue_number"), md)
    git_commit_and_push_with_retry(
        root,
        modified_paths,
        f"ledger(verdict): {task_id} {submission_id} ({'PASS' if verdict['passed'] else verdict['failure_code']})",
    )
    return True, artifact_addr, md


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate verdict.json and publish to OpenRSI ledger")
    parser.add_argument("--envelope", required=True, help="Path to submission_envelope.json")
    parser.add_argument("--verdict", required=True, help="Path to verdict.json")
    parser.add_argument("--summary-only", action="store_true", help="Only render step summary (fork PR mode)")
    parser.add_argument("--comment-out", default=None, help="Optional path to write formatted Markdown score card")
    parser.add_argument("--root", default=None, help="Optional repository root path")
    args = parser.parse_args(argv)

    root = get_repo_root(args.root)
    try:
        envelope = read_json(Path(args.envelope), strict_finite=True)
        verdict = read_json(Path(args.verdict), strict_finite=True)
        if not isinstance(envelope, dict) or not isinstance(verdict, dict):
            raise ValueError("Envelope and verdict must be JSON objects")
        changed, artifact_addr, md = publish_verdict(root, envelope, verdict, summary_only=args.summary_only)
    except Exception as exc:
        print(f"Verdict validation/publish failed: {exc}", file=sys.stderr)
        write_github_output({"ledger_changed": "false"})
        return 1

    if args.comment_out:
        Path(args.comment_out).write_text(md, encoding="utf-8")
    if artifact_addr:
        print(f"Published verified artifact {artifact_addr}")
    else:
        print("Published verdict summary.")
    write_github_output({"ledger_changed": "true" if changed else "false"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
