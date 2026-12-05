"""Expire stale task leases and reopen tasks in the permanent ledger."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

_ROOT_FOR_IMPORT = str(Path(__file__).resolve().parent.parent.parent)
if _ROOT_FOR_IMPORT not in sys.path:
    sys.path.insert(0, _ROOT_FOR_IMPORT)

from scripts.ci.common import (
    get_git_short_sha,
    get_repo_root,
    git_commit_and_push_with_retry,
    parse_iso_utc,
    post_issue_comment,
    read_json,
    recompute_status_doc,
    utc_now,
    utc_now_iso,
    validate_ledger_snapshot,
    write_github_output,
    write_json_atomic,
)


def run_janitor(root: Path) -> tuple[bool, list[str]]:
    now_dt = utc_now()
    now_iso = utc_now_iso(now_dt)
    data_dir = root / "data"

    leases_doc = read_json(data_dir / "leases.json")
    tasks_doc = read_json(data_dir / "tasks.json")
    dag_doc = read_json(data_dir / "dag.json")

    expired_leases: list[dict[str, Any]] = []
    for lease in leases_doc["leases"]:
        if lease.get("status") == "active" and parse_iso_utc(lease["expires_at"]) <= now_dt:
            lease["status"] = "expired"
            expired_leases.append(lease)

    active_by_task: dict[str, list[dict[str, Any]]] = {}
    for lease in leases_doc["leases"]:
        if lease.get("status") == "active":
            active_by_task.setdefault(lease["task_id"], []).append(lease)

    dag_nodes = {n.get("task_id") or n["id"]: n for n in dag_doc["nodes"]}
    reopened_tasks: list[str] = []
    for task in tasks_doc["tasks"]:
        tid = task["task_id"]
        if task.get("status") in {"leased", "arena"} and not active_by_task.get(tid):
            task["status"] = "open"
            task["active_lease_id"] = None
            task["active_claimant_login"] = None
            task["active_claimant_id"] = None
            if tid in dag_nodes:
                dag_nodes[tid]["status"] = "open"
            reopened_tasks.append(tid)

    changed = bool(expired_leases or reopened_tasks)
    if not changed:
        return False, []

    leases_doc["updated_at"] = now_iso
    tasks_doc["updated_at"] = now_iso
    dag_doc["updated_at"] = now_iso
    write_json_atomic(data_dir / "leases.json", leases_doc)
    write_json_atomic(data_dir / "tasks.json", tasks_doc)
    write_json_atomic(data_dir / "dag.json", dag_doc)
    status_doc = recompute_status_doc(root, now_iso=now_iso, ledger_commit=get_git_short_sha(root))
    write_json_atomic(data_dir / "status.json", status_doc)
    validate_ledger_snapshot(root)

    for lease in expired_leases:
        post_issue_comment(
            lease.get("issue_number"),
            f"Lease `{lease['lease_id']}` on `{lease['task_id']}` expired at `{lease['expires_at']}`; task reopened.",
        )
    return True, [l["lease_id"] for l in expired_leases]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Expire stale OpenRSI leases and reopen tasks")
    parser.add_argument("--root", default=None, help="Optional repository root path")
    args = parser.parse_args(argv)

    root = get_repo_root(args.root)
    changed, expired_ids = run_janitor(root)
    if changed:
        print(f"Expired leases: {expired_ids}")
        git_commit_and_push_with_retry(root, ["data"], f"ledger(janitor): expired {len(expired_ids)} stale lease(s)")
    else:
        print("No stale active leases found.")
    write_github_output({"ledger_changed": "true" if changed else "false"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
