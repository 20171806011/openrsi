"""Tests for lease_janitor, audit_workflows, and validate_schemas."""

from __future__ import annotations

import json
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_workflows import HARDENED_DOCKER_FLAGS, audit_workflows
from scripts.ci.lease_janitor import run_janitor
from scripts.validate_schemas import validate_all


def _copy_all(dst: Path) -> Path:
    for folder in ("data", "registry", "schemas", ".github"):
        shutil.copytree(REPO_ROOT / folder, dst / folder)
    shutil.copy2(REPO_ROOT / "config.json", dst / "config.json")
    return dst


def test_audit_workflows_passes_repo_and_catches_violations(tmp_path: Path) -> None:
    assert audit_workflows(REPO_ROOT) == []

    root = _copy_all(tmp_path)
    sub_wf = root / ".github" / "workflows" / "openrsi-verify-submission.yml"
    orig = sub_wf.read_text(encoding="utf-8")

    # head_ref interpolation in run:
    sub_wf.write_text(orig + "\n      - run: echo ${{ github.head_ref }}\n", encoding="utf-8")
    errs = audit_workflows(root)
    assert any("github.head_ref" in e for e in errs)

    # pull_request_target
    sub_wf.write_text(orig.replace("pull_request:", "pull_request_target:"), encoding="utf-8")
    errs2 = audit_workflows(root)
    assert any("pull_request_target" in e for e in errs2)


def test_validate_schemas_passes_repo_and_detects_nan_and_sha_drift(tmp_path: Path) -> None:
    assert validate_all(REPO_ROOT) == []

    root = _copy_all(tmp_path)
    lb_p = root / "data" / "leaderboard.json"
    lb_doc = json.loads(lb_p.read_text(encoding="utf-8"))
    lb_doc["entries"][0]["primary_score"] = float("nan")
    lb_p.write_text(json.dumps(lb_doc, allow_nan=True), encoding="utf-8")
    errs = validate_all(root)
    assert errs, "Expected validate_all to reject NaN in leaderboard.json"


def test_lease_janitor_reopens_task_and_keeps_valid_lease(tmp_path: Path, monkeypatch) -> None:
    root = _copy_all(tmp_path)
    monkeypatch.setenv("OPENRSI_DRY_RUN", "1")
    now = datetime.now(timezone.utc)

    leases_p = root / "data" / "leases.json"
    ldoc = json.loads(leases_p.read_text(encoding="utf-8"))
    ldoc["leases"] = [
        {
            "lease_id": "lease-valid",
            "task_id": "b1-kv-quant-2bit",
            "claimant_id": 11,
            "claimant_login": "u11",
            "mode": "exclusive_lease",
            "agent_name": "a1",
            "issue_number": 1,
            "status": "active",
            "claimed_at": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": (now + timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "renewals": 0,
            "last_renewed_at": None,
        },
        {
            "lease_id": "lease-stale",
            "task_id": "b4-sample-efficient-opt",
            "claimant_id": 22,
            "claimant_login": "u22",
            "mode": "exclusive_lease",
            "agent_name": "a2",
            "issue_number": 2,
            "status": "active",
            "claimed_at": (now - timedelta(hours=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": (now - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "renewals": 0,
            "last_renewed_at": None,
        },
    ]
    leases_p.write_text(json.dumps(ldoc), encoding="utf-8")

    tasks_p = root / "data" / "tasks.json"
    tdoc = json.loads(tasks_p.read_text(encoding="utf-8"))
    for t in tdoc["tasks"]:
        if t["task_id"] == "b4-sample-efficient-opt":
            t["status"] = "leased"
            t["active_lease_id"] = "lease-stale"
            t["active_claimant_login"] = "u22"
            t["active_claimant_id"] = 22
    tasks_p.write_text(json.dumps(tdoc), encoding="utf-8")

    changed, expired = run_janitor(root)
    assert changed is True and expired == ["lease-stale"]
    tasks_after = {t["task_id"]: t for t in json.loads(tasks_p.read_text(encoding="utf-8"))["tasks"]}
    assert tasks_after["b4-sample-efficient-opt"]["status"] == "open"
    assert tasks_after["b4-sample-efficient-opt"]["active_lease_id"] is None
    assert validate_all(root) == []


@pytest.mark.parametrize("flag", HARDENED_DOCKER_FLAGS)
def test_audit_workflows_catches_each_removed_docker_flag_with_sandbox_py_present(
    tmp_path: Path, flag: str
) -> None:
    root = _copy_all(tmp_path)
    sandbox_dst = root / "verifier" / "openrsi_verifier" / "sandbox.py"
    sandbox_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "verifier" / "openrsi_verifier" / "sandbox.py", sandbox_dst)

    sub_wf = root / ".github" / "workflows" / "openrsi-verify-submission.yml"
    orig = sub_wf.read_text(encoding="utf-8")
    assert flag in orig
    sub_wf.write_text(orig.replace(flag, ""), encoding="utf-8")

    errs = audit_workflows(root)
    assert any("missing hardened Docker flag" in e and flag in e for e in errs)


@pytest.mark.parametrize(
    "expr",
    [
        "${{github.event.issue.title}}",
        "${{  github.event.comment.body  }}",
        "${{github.head_ref}}",
        "${{\tinputs.task_id}}",
    ],
)
def test_audit_workflows_catches_whitespace_variants_in_run_interpolation(
    tmp_path: Path, expr: str
) -> None:
    root = _copy_all(tmp_path)
    desk_wf = root / ".github" / "workflows" / "openrsi-desk-ops.yml"
    orig = desk_wf.read_text(encoding="utf-8")
    desk_wf.write_text(
        orig + f"\n  test_interp:\n    runs-on: ubuntu-latest\n    steps:\n      - run: 'echo {expr}'\n",
        encoding="utf-8",
    )

    errs = audit_workflows(root)
    assert any("forbidden GitHub expression interpolation" in e for e in errs)


def test_audit_workflows_lean4_zero_mathlib_allows_comments_and_blocks_commands(
    tmp_path: Path,
) -> None:
    root = _copy_all(tmp_path)
    lean_wf = root / ".github" / "workflows" / "openrsi-verify-lean4.yml"
    orig = lean_wf.read_text(encoding="utf-8")

    # Allowed case: YAML comment + shell comment mentioning zero/no Mathlib
    allowed_wf = (
        orig
        + "\n  test_lean_ok:\n    runs-on: ubuntu-latest\n    steps:\n"
        + "      # Standalone Lean v4.36.0 (zero Mathlib)\n"
        + "      - name: Echo zero-Mathlib note\n"
        + "        run: |\n"
        + "          # zero Mathlib / no Mathlib comment\n"
        + '          echo "lean ok"\n'
    )
    lean_wf.write_text(allowed_wf, encoding="utf-8")
    assert audit_workflows(root) == []

    # Blocked case 1: Mathlib command in run: (even with (zero Mathlib) in workflow)
    lean_wf.write_text(
        orig + "\n  test_lean_bad1:\n    runs-on: ubuntu-latest\n    steps:\n      - run: lake exe cache get mathlib\n",
        encoding="utf-8",
    )
    errs_cmd = audit_workflows(root)
    assert any("Mathlib" in e for e in errs_cmd)

    # Blocked case 2: Inline comment bypass attempt
    lean_wf.write_text(
        orig + "\n  test_lean_bad2:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -sSf https://example.com/mathlib.tar.gz # zero Mathlib\n",
        encoding="utf-8",
    )
    errs_inline = audit_workflows(root)
    assert any("Mathlib" in e for e in errs_inline)

    # Blocked case 3: env: / with: referencing mathlib
    lean_wf.write_text(
        orig + '\n  test_lean_bad3:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Env check\n        env:\n          MATHLIB_CACHE: "/tmp/m"\n        run: echo ok\n',
        encoding="utf-8",
    )
    errs_env = audit_workflows(root)
    assert any("Mathlib" in e for e in errs_env)

    # Blocked case 4: unqualified step name referencing Mathlib
    lean_wf.write_text(
        orig + "\n  test_lean_bad4:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Install Mathlib\n        run: echo ok\n",
        encoding="utf-8",
    )
    errs_name = audit_workflows(root)
    assert any("Mathlib" in e for e in errs_name)
