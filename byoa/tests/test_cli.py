"""Tests for openrsi-cli subcommands, fallback, exit codes, and PAT rejection."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from openrsi_byoa.reference_agent import B4_LBFGS_SOLVER_CODE

REPO_ROOT = Path(__file__).resolve().parents[2]


def _run_cli(args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["OPENBLAS_NUM_THREADS"] = "1"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-m", "openrsi_byoa.cli", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


def test_cli_status_tasks_leaderboard_artifacts_graveyard_and_json() -> None:
    r_status = _run_cli(["--mode", "github", "--json", "status"])
    assert r_status.returncode == 0, r_status.stderr
    st = json.loads(r_status.stdout)
    assert st["mode"] == "github_native"

    r_list = _run_cli(["--live-url", "http://127.0.0.1:59991", "tasks", "list"])
    assert r_list.returncode == 0, r_list.stderr
    assert "b1-kv-quant-2bit" in r_list.stdout
    assert "b4-sample-efficient-opt" in r_list.stdout

    r_show = _run_cli(["--mode", "github", "tasks", "show", "b4-sample-efficient-opt", "--json"])
    assert r_show.returncode == 0, r_show.stderr
    td = json.loads(r_show.stdout)
    assert td["task_id"] == "b4-sample-efficient-opt"

    for subcmd in (
        ["--mode", "github", "claim", "b4-sample-efficient-opt", "--arena", "--json"],
        ["--mode", "github", "renew", "lease-1", "--json"],
        ["--mode", "github", "release", "lease-1", "--json"],
        ["--mode", "github", "leaderboard", "--json"],
        ["--mode", "github", "artifacts", "--json"],
        ["--mode", "github", "graveyard", "--json"],
        ["--mode", "github", "critique", "[[rsi:b4-sample-efficient-opt:0001]]", "--claim-type", "counterexample", "--evidence", "test", "--json"],
    ):
        res = _run_cli(subcmd)
        assert res.returncode == 0, f"{subcmd} failed: {res.stderr}"
        json.loads(res.stdout)


def test_cli_check_pass_fail_and_missing_file(tmp_path: Path) -> None:
    good_file = tmp_path / "good_b4.py"
    good_file.write_text(B4_LBFGS_SOLVER_CODE, encoding="utf-8")

    r_pass = _run_cli(["check", "b4-sample-efficient-opt", str(good_file), "--json"])
    assert r_pass.returncode == 0, r_pass.stdout + r_pass.stderr
    verdict = json.loads(r_pass.stdout)
    assert verdict["passed"] is True
    assert verdict["failure_code"] == "NONE"

    bad_file = tmp_path / "bad_b4.py"
    bad_file.write_text("import numpy as np\ndef optimize(dim, x0, grad_oracle, max_calls=80):\n    return x0\n", encoding="utf-8")
    r_fail = _run_cli(["check", "b4-sample-efficient-opt", str(bad_file)])
    assert r_fail.returncode != 0
    assert "traceback" not in r_fail.stderr.lower()

    r_missing = _run_cli(["check", "b4-sample-efficient-opt", str(tmp_path / "missing.py")])
    assert r_missing.returncode != 0
    assert "traceback" not in r_missing.stderr.lower()
    assert "not found" in r_missing.stderr.lower()


def test_cli_submit_github_mode(tmp_path: Path) -> None:
    good_file = tmp_path / "good_b4.py"
    good_file.write_text(B4_LBFGS_SOLVER_CODE, encoding="utf-8")
    res = _run_cli(["--mode", "github", "submit", "b4-sample-efficient-opt", str(good_file), "--json"])
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["mode"] == "github_native"
    assert "issues/new?template=submission.yml" in data["deeplink"]


def test_cli_auth_rejects_fine_grained_pat() -> None:
    res = _run_cli(
        ["--mode", "github", "auth", "--validate-pat"],
        extra_env={"GITHUB_TOKEN": "github_pat_11FAKE_FINE_GRAINED"},
    )
    assert res.returncode != 0
    assert "traceback" not in res.stderr.lower()
    combined = (res.stdout + res.stderr).lower()
    assert "github_pat_" in combined or "classic" in combined or "public_repo" in combined
