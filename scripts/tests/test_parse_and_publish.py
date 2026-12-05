"""Tests for parse_submission, parse_and_route, and publish_verdict."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.ci.desk_ops import process_event
from scripts.ci.parse_submission import _read_pr_file_content, build_submission_envelope
from scripts.ci.publish_verdict import (
    format_scorecard_markdown,
    project_resource_footprint,
    publish_verdict,
)


def _reset_test_leases(dst: Path) -> None:
    data_dir = dst / "data"
    leases_doc = json.loads((data_dir / "leases.json").read_text(encoding="utf-8"))
    leases_doc["leases"] = []
    (data_dir / "leases.json").write_text(json.dumps(leases_doc, indent=2) + "\n", encoding="utf-8")

    tasks_doc = json.loads((data_dir / "tasks.json").read_text(encoding="utf-8"))
    for task in tasks_doc.get("tasks", []):
        task["status"] = "open"
        task["active_lease_id"] = None
        task["active_claimant_login"] = None
        task["active_claimant_id"] = None
        task["crowding_score"] = 0
    (data_dir / "tasks.json").write_text(json.dumps(tasks_doc, indent=2) + "\n", encoding="utf-8")

    dag_doc = json.loads((data_dir / "dag.json").read_text(encoding="utf-8"))
    for node in dag_doc.get("nodes", []):
        node["status"] = "open"
    (data_dir / "dag.json").write_text(json.dumps(dag_doc, indent=2) + "\n", encoding="utf-8")

    status_doc = json.loads((data_dir / "status.json").read_text(encoding="utf-8"))
    status_doc["counts"]["tasks_open"] = status_doc["counts"]["tasks_total"]
    status_doc["counts"]["active_leases"] = 0
    (data_dir / "status.json").write_text(json.dumps(status_doc, indent=2) + "\n", encoding="utf-8")


def _copy_ledger_tree(dst: Path) -> Path:
    for folder in ("data", "registry", "schemas", "scripts"):
        shutil.copytree(REPO_ROOT / folder, dst / folder)
    shutil.copy2(REPO_ROOT / "config.json", dst / "config.json")
    _reset_test_leases(dst)
    return dst


def _make_env_and_verdict(
    root: Path,
    *,
    task_id: str = "b4-sample-efficient-opt",
    submission_id: str = "sub-test-1",
    passed: bool = True,
    failure_code: str = "NONE",
    primary_score: float = 0.00001,
    diag: str = "verified ok",
    counterexample: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    tasks = {t["task_id"]: t for t in json.loads((root / "data" / "tasks.json").read_text(encoding="utf-8"))["tasks"]}
    spec = tasks[task_id]
    code = "def optimize(grad_oracle, dim, budget):\n    return [0.0] * dim\n"
    code_sha = hashlib.sha256(code.encode("utf-8")).hexdigest()
    envelope = {
        "schema_version": "openrsi.submission.v1",
        "submission_id": submission_id,
        "task_id": task_id,
        "track": spec["track"],
        "contributor_id": 777,
        "contributor_login": "tester777",
        "source_channel": "github_issue",
        "issue_number": 9,
        "parent_artifact_addr": None,
        "code": code,
        "code_sha256": code_sha,
        "submitted_at": "2026-12-03T18:00:00Z",
    }
    verdict = {
        "schema_version": "openrsi.verdict.v1",
        "submission_id": submission_id,
        "task_id": task_id,
        "track": spec["track"],
        "code_sha256": code_sha,
        "spec_sha256": spec["spec_sha256"],
        "passed": passed,
        "failure_code": failure_code,
        "primary_score": primary_score,
        "metrics": {"worst_rel_gap": primary_score},
        "budget_report": {"runtime_ms": 12.5, "calls": 50, "peak_rss_bytes": 1024, "k": 4, "rank": 2},
        "sandbox_tier": "docker",
        "seed_commitment": "e" * 64,
        "sanitized_diagnostics": diag,
        "counterexample_sanitized": counterexample,
        "verified_at": "2026-12-03T18:00:02Z",
    }
    return envelope, verdict


def test_project_resource_footprint_strips_extra_keys() -> None:
    fp = project_resource_footprint({"runtime_ms": 12.3, "bytes": 64, "calls": 10, "steps": 5, "peak_rss_bytes": 999, "k": 16, "rank": 23})
    assert fp == {"runtime_ms": 12.3, "bytes": 64, "calls": 10, "steps": 5}


def test_parse_submission_and_parse_and_route_cli(tmp_path: Path) -> None:
    root = _copy_ledger_tree(tmp_path)
    ev_p = root / "ev.json"
    out_p = root / "env.json"
    ev_p.write_text(
        json.dumps(
            {
                "action": "opened",
                "sender": {"id": 777, "login": "tester777", "type": "User"},
                "issue": {
                    "number": 12,
                    "title": "[SUBMISSION] b4-sample-efficient-opt",
                    "user": {"id": 777, "login": "tester777", "type": "User"},
                    "body": "### Task ID\nb4-sample-efficient-opt\n### Track\ntrack_b_python\n### Code Payload\n```python\n### comment inside code\ndef optimize(g, d, b):\n    return [0.0]*d\n```",
                },
            }
        ),
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["GITHUB_EVENT_PATH"] = str(ev_p)
    env["OPENRSI_DRY_RUN"] = "1"
    proc = subprocess.run(
        [sys.executable, str(root / "scripts" / "ci" / "parse_and_route.py"), "--out", str(out_p), "--exclude-track", "track_a_lean"],
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(out_p.read_text(encoding="utf-8"))
    assert parsed["task_id"] == "b4-sample-efficient-opt"
    assert "### comment inside code" in parsed["code"]


def test_parse_submission_respects_exclusive_lease_and_track_filter(tmp_path: Path) -> None:
    root = _copy_ledger_tree(tmp_path)
    # User 101 leases b4-sample-efficient-opt
    process_event(
        {
            "action": "opened",
            "sender": {"id": 101, "login": "alice", "type": "User"},
            "issue": {
                "number": 1,
                "title": "[CLAIM] b4-sample-efficient-opt",
                "user": {"id": 101, "login": "alice", "type": "User"},
                "body": "### Task ID\nb4-sample-efficient-opt\n### Mode\nexclusive_lease\n### Agent Name\na1",
            },
        },
        root,
    )
    # User 202 tries to submit -> blocked
    ok_other, _, msg = build_submission_envelope(
        {
            "action": "opened",
            "sender": {"id": 202, "login": "bob", "type": "User"},
            "issue": {
                "number": 2,
                "title": "[SUBMISSION] b4-sample-efficient-opt",
                "user": {"id": 202, "login": "bob", "type": "User"},
                "body": "### Task ID\nb4-sample-efficient-opt\n### Track\ntrack_b_python\n### Code Payload\n```python\nx=1\n```",
            },
        },
        root,
    )
    assert ok_other is False and "exclusively leased" in msg

    # Lean task excluded when --exclude-track track_a_lean
    ok_excl, _, _ = build_submission_envelope(
        {
            "action": "opened",
            "sender": {"id": 101, "login": "alice", "type": "User"},
            "issue": {
                "number": 3,
                "title": "[SUBMISSION] b1-theory-error-bound-lean",
                "user": {"id": 101, "login": "alice", "type": "User"},
                "body": "### Task ID\nb1-theory-error-bound-lean\n### Track\ntrack_a_lean\n### Code Payload\n```lean\nimport Spec\n```",
            },
        },
        root,
        exclude_tracks={"track_a_lean"},
    )
    assert ok_excl is False


def test_publish_verdict_pass_fail_graveyard_sanitization_and_summary_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _copy_ledger_tree(tmp_path)
    monkeypatch.setenv("OPENRSI_DRY_RUN", "1")

    # Summary-only does not mutate ledger
    env_p, ver_p = _make_env_and_verdict(root, submission_id="sub-sum-only")
    before_arts = (root / "data" / "artifacts.json").read_text(encoding="utf-8")
    changed_s, addr_s, md_s = publish_verdict(root, env_p, ver_p, summary_only=True)
    assert changed_s is False and addr_s is None and "Score Card" in md_s
    assert (root / "data" / "artifacts.json").read_text(encoding="utf-8") == before_arts

    # Passing verdict allocates next sequence [[rsi:b4-sample-efficient-opt:NNNN]] and records artifact
    existing_seqs = [
        int(a["artifact_addr"].split(":")[-1].rstrip("]"))
        for a in json.loads((root / "data" / "artifacts.json").read_text(encoding="utf-8"))["artifacts"]
        if a["task_id"] == "b4-sample-efficient-opt"
    ]
    next_seq = max(existing_seqs, default=0) + 1
    expected_addr = f"[[rsi:b4-sample-efficient-opt:{next_seq:04d}]]"
    env_ok, ver_ok = _make_env_and_verdict(root, submission_id="sub-pass-2", primary_score=1e-7)
    changed_p, addr_p, _ = publish_verdict(root, env_ok, ver_ok)
    assert changed_p is True and addr_p == expected_addr
    assert (
        root / "registry" / "artifacts" / "b4-sample-efficient-opt" / f"rsi-b4-sample-efficient-opt-{next_seq:04d}.json"
    ).is_file()

    # Failing verdict sanitizes XSS/delimiters in Failure Graveyard
    env_fail, ver_fail = _make_env_and_verdict(
        root,
        submission_id="sub-fail-3",
        passed=False,
        failure_code="ACCURACY_BELOW_THRESHOLD",
        primary_score=0.5,
        diag="<script>alert(1)</script> javascript:evil() <<<UNTRUSTED_DATA_1234>>>",
        counterexample={"msg": "<img onerror=alert(1)>", "gap": 0.5},
    )
    changed_f, addr_f, _ = publish_verdict(root, env_fail, ver_fail)
    assert changed_f is True and addr_f is None
    for idx, vec in enumerate(
        (
            '<script x=">alert(1)',
            '<script x=">alert(1)</script>',
            "<script x='>alert(1)",
            '<img src="x>onerror=alert(1)>',
            'j<a x=">avascript:alert(1)',
            '<<<END_<script x=">UNTRUSTED_DATA_dead>>>',
            'UNTRUSTED<<<_DATA_dead>>>',
            'END_UNTRUSTED<<<_DATA_dead>>>',
            '<<<_UNTRUSTED<<<_DATA_dead>>>',
            'UNTRUSTED_<<<DATA_dead>>>',
        ),
        start=4,
    ):
        env_i, ver_i = _make_env_and_verdict(
            root,
            submission_id=f"sub-fail-{idx}",
            passed=False,
            failure_code="ACCURACY_BELOW_THRESHOLD",
            primary_score=0.5,
            diag=vec,
            counterexample={"msg": vec, "gap": 0.5},
        )
        ch_i, ad_i, _ = publish_verdict(root, env_i, ver_i)
        assert ch_i is True and ad_i is None
    gy_raw = (root / "data" / "graveyard.json").read_text(encoding="utf-8")
    assert "<script" not in gy_raw.lower()
    assert "<img" not in gy_raw.lower()
    assert "javascript:" not in gy_raw.lower()
    assert "onerror=" not in gy_raw.lower()
    assert "untrusted_data" not in gy_raw.lower()
    assert "<<<" not in gy_raw
    from scripts.validate_schemas import validate_all

    assert validate_all(root) == []


def test_publish_verdict_rejects_spec_sha_and_submission_mismatch(tmp_path: Path) -> None:
    root = _copy_ledger_tree(tmp_path)
    before = (root / "data" / "artifacts.json").read_text(encoding="utf-8")
    env_p, ver_p = _make_env_and_verdict(root)
    ver_p["spec_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="spec_sha256 mismatch"):
        publish_verdict(root, env_p, ver_p)
    assert (root / "data" / "artifacts.json").read_text(encoding="utf-8") == before


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return proc.stdout.strip()


def test_parse_submission_fork_pr_via_refs_pull_head_without_checkout(tmp_path: Path) -> None:
    origin_bare = tmp_path / "origin.git"
    origin_bare.mkdir()
    _git(origin_bare, "init", "--bare", "-b", "main")

    seed_wt = tmp_path / "seed_wt"
    seed_wt.mkdir()
    _git(seed_wt, "init", "-b", "main")
    _git(seed_wt, "config", "user.name", "Test")
    _git(seed_wt, "config", "user.email", "test@example.com")
    _copy_ledger_tree(seed_wt)
    sub_dir = seed_wt / "submissions" / "b4-sample-efficient-opt"
    sub_dir.mkdir(parents=True, exist_ok=True)
    (sub_dir / "existing.py").write_text("OLD_MAIN_CODE\n", encoding="utf-8")
    (sub_dir / "deleted.py").write_text("TO_BE_DELETED\n", encoding="utf-8")
    _git(seed_wt, "add", ".")
    _git(seed_wt, "commit", "-m", "init main")
    base_sha = _git(seed_wt, "rev-parse", "HEAD")
    _git(seed_wt, "remote", "add", "origin", str(origin_bare))
    _git(seed_wt, "push", "origin", "main")

    fork_wt = tmp_path / "fork_wt"
    _git(tmp_path, "clone", "--branch", "main", str(origin_bare), str(fork_wt))
    _git(fork_wt, "config", "user.name", "ForkUser")
    _git(fork_wt, "config", "user.email", "fork@example.com")
    (fork_wt / "submissions" / "b4-sample-efficient-opt" / "existing.py").write_text(
        "FORK_PR_CODE\n", encoding="utf-8"
    )
    _git(fork_wt, "rm", "submissions/b4-sample-efficient-opt/deleted.py")
    _git(fork_wt, "add", "submissions/b4-sample-efficient-opt/existing.py")
    _git(fork_wt, "commit", "-m", "fork pr change")
    head_sha = _git(fork_wt, "rev-parse", "HEAD")
    _git(fork_wt, "push", "origin", "HEAD:refs/pull/42/head")

    ci_checkout = tmp_path / "ci_checkout"
    _git(tmp_path, "clone", "--branch", "main", "--single-branch", str(origin_bare), str(ci_checkout))

    event = {
        "action": "opened",
        "sender": {"id": 888, "login": "forker", "type": "User"},
        "pull_request": {
            "number": 42,
            "user": {"id": 888, "login": "forker", "type": "User"},
            "base": {"sha": base_sha},
            "head": {"sha": head_sha, "repo": {"fork": True}},
        },
    }
    ok, envelope, msg = build_submission_envelope(event, ci_checkout)
    assert ok is True, msg
    assert envelope is not None
    assert envelope["source_channel"] == "github_pr"
    assert envelope["issue_number"] == 42
    assert envelope["code"] == "FORK_PR_CODE\n"
    assert (ci_checkout / "submissions" / "b4-sample-efficient-opt" / "existing.py").read_text(encoding="utf-8") == "OLD_MAIN_CODE\n"

    # Deletion-only PR must be ignored (--diff-filter=ACMRT)
    del_wt = tmp_path / "del_wt"
    _git(tmp_path, "clone", "--branch", "main", str(origin_bare), str(del_wt))
    _git(del_wt, "config", "user.name", "ForkUser")
    _git(del_wt, "config", "user.email", "fork@example.com")
    _git(del_wt, "rm", "submissions/b4-sample-efficient-opt/deleted.py")
    _git(del_wt, "commit", "-m", "delete only")
    del_head_sha = _git(del_wt, "rev-parse", "HEAD")
    _git(del_wt, "push", "origin", "HEAD:refs/pull/43/head")

    ok_del, _, msg_del = build_submission_envelope(
        {
            "action": "opened",
            "sender": {"id": 888, "login": "forker", "type": "User"},
            "pull_request": {
                "number": 43,
                "user": {"id": 888, "login": "forker", "type": "User"},
                "base": {"sha": base_sha},
                "head": {"sha": del_head_sha, "repo": {"fork": True}},
            },
        },
        ci_checkout,
    )
    assert ok_del is False
    assert "non-baseline submission file" in msg_del


def test_parse_submission_fork_pr_contents_api_fallback_and_no_main_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _copy_ledger_tree(tmp_path)
    sub_dir = root / "submissions" / "b4-sample-efficient-opt"
    sub_dir.mkdir(parents=True, exist_ok=True)
    (sub_dir / "existing.py").write_text("STALE_MAIN_CODE\n", encoding="utf-8")

    # Case A: No token / missing git object -> MUST raise FileNotFoundError, never read main disk
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with pytest.raises(FileNotFoundError):
        _read_pr_file_content(
            root,
            "f" * 40,
            "submissions/b4-sample-efficient-opt/existing.py",
            pr_number=99,
            repo="20171806011/openrsi",
        )

    # Case B: Contents API base64 fallback
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_REPOSITORY", "20171806011/openrsi")
    head_sha = "e" * 40
    base_sha = "a" * 40

    class _FakeResp(io.BytesIO):
        def __init__(self, data: bytes, status: int = 200) -> None:
            super().__init__(data)
            self.status = status

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: Any) -> None:
            self.close()

    def _fake_urlopen_contents(req: urllib.request.Request, timeout: int = 20) -> _FakeResp:
        url = req.full_url
        if "/pulls/99/files" in url:
            payload = [
                {
                    "filename": "submissions/b4-sample-efficient-opt/existing.py",
                    "status": "modified",
                    "raw_url": "https://raw.githubusercontent.com/20171806011/openrsi/eee/submissions/b4-sample-efficient-opt/existing.py",
                }
            ]
            return _FakeResp(json.dumps(payload).encode("utf-8"))
        if f"/contents/submissions/b4-sample-efficient-opt/existing.py?ref={head_sha}" in url:
            b64 = base64.b64encode(b"NEW_API_PR_CODE\n").decode("ascii")
            return _FakeResp(json.dumps({"encoding": "base64", "content": b64}).encode("utf-8"))
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen_contents)
    pr_event = {
        "action": "opened",
        "sender": {"id": 888, "login": "forker", "type": "User"},
        "pull_request": {
            "number": 99,
            "user": {"id": 888, "login": "forker", "type": "User"},
            "base": {"sha": base_sha},
            "head": {"sha": head_sha, "repo": {"fork": True}},
        },
    }
    ok_api, env_api, msg_api = build_submission_envelope(pr_event, root)
    assert ok_api is True, msg_api
    assert env_api is not None
    assert env_api["code"] == "NEW_API_PR_CODE\n"

    # Case C: raw_url fallback when /contents/ returns HTTP error
    def _fake_urlopen_raw(req: urllib.request.Request, timeout: int = 20) -> _FakeResp:
        url = req.full_url
        if "/pulls/99/files" in url:
            payload = [
                {
                    "filename": "submissions/b4-sample-efficient-opt/existing.py",
                    "status": "modified",
                    "raw_url": "https://raw.githubusercontent.com/20171806011/openrsi/eee/submissions/b4-sample-efficient-opt/existing.py",
                }
            ]
            return _FakeResp(json.dumps(payload).encode("utf-8"))
        if "/contents/" in url:
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
        if url.startswith("https://raw.githubusercontent.com/"):
            return _FakeResp(b"RAW_URL_PR_CODE\n")
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen_raw)
    ok_raw, env_raw, msg_raw = build_submission_envelope(pr_event, root)
    assert ok_raw is True, msg_raw
    assert env_raw is not None
    assert env_raw["code"] == "RAW_URL_PR_CODE\n"


@pytest.mark.parametrize(
    "bad_path",
    [
        "submissions/b1-kv-quant-2bit/../../data/tasks.json",
        "submissions/b1-kv-quant-2bit/a/../b.py",
        "/etc/passwd",
        "C:submissions/b1-kv-quant-2bit/a.py",
        "submissions\\b1-kv-quant-2bit\\..\\a.py",
        "submissions/b1-kv-quant-2bit/./a.py",
        "submissions/b1-kv-quant-2bit//a.py",
    ],
)
def test_parse_submission_rejects_pr_path_traversal(tmp_path: Path, bad_path: str) -> None:
    root = _copy_ledger_tree(tmp_path)
    with pytest.raises(ValueError):
        _read_pr_file_content(root, "a" * 40, bad_path)

    ok, env, msg = build_submission_envelope(
        {
            "action": "opened",
            "sender": {"id": 888, "login": "forker", "type": "User"},
            "changed_files": [bad_path],
            "pull_request": {
                "number": 77,
                "user": {"id": 888, "login": "forker", "type": "User"},
                "base": {"sha": "b" * 40},
                "head": {"sha": "a" * 40},
            },
        },
        root,
    )
    assert ok is False
    assert env is None
    assert "Rejected" in msg or "Unsafe" in msg


def test_publish_verdict_summary_only_rejects_non_finite_and_escapes_diag_backticks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _copy_ledger_tree(tmp_path)
    monkeypatch.setenv("OPENRSI_DRY_RUN", "1")
    monkeypatch.setitem(sys.modules, "openrsi_verifier.models", None)

    for mutator in (
        lambda env, ver: ver.__setitem__("primary_score", float("nan")),
        lambda env, ver: ver["metrics"].__setitem__("worst_rel_gap", float("inf")),
        lambda env, ver: ver["budget_report"].__setitem__("runtime_ms", float("-inf")),
    ):
        env_p, ver_p = _make_env_and_verdict(root, submission_id="sub-nonfinite")
        mutator(env_p, ver_p)
        with pytest.raises(ValueError, match="Non-finite"):
            publish_verdict(root, env_p, ver_p, summary_only=True)

    env_ok, ver_ok = _make_env_and_verdict(
        root,
        submission_id="sub-bt",
        diag="err in `foo` ```\n# Injected",
    )
    ver_ok["metrics"]["bad`key\n|pipe"] = 1.0
    ver_ok["budget_report"]["b`key\n|pipe"] = 2
    md = format_scorecard_markdown(env_ok, ver_ok, None)
    diag_lines = [ln for ln in md.splitlines() if ln.startswith("**Diagnostics**:")]
    assert len(diag_lines) == 1
    diag_line = diag_lines[0]
    assert diag_line.startswith("**Diagnostics**: `")
    assert diag_line.endswith("`")
    assert diag_line.count("`") == 2
    assert "# Injected" in diag_line
    assert "\n" not in diag_line
    assert "bad'key /pipe" in md
    assert "b'key /pipe" in md
