"""Tests for byoa/openrsi-local-check.sh (LF + Git Bash execution) and byoa/Dockerfile.agent."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from openrsi_byoa.reference_agent import B4_LBFGS_SOLVER_CODE

BYOA_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BYOA_DIR.parent
SH_PATH = BYOA_DIR / "openrsi-local-check.sh"
DOCKERFILE_PATH = BYOA_DIR / "Dockerfile.agent"
GIT_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")


def _bash_exe() -> str:
    if GIT_BASH.is_file():
        return str(GIT_BASH)
    found = shutil.which("bash")
    if found and (os.name != "nt" or "system32" not in found.lower()):
        return found
    pytest.skip("bash executable not present")


def test_local_check_sh_is_strictly_lf_only() -> None:
    raw = SH_PATH.read_bytes()
    assert b"\r\n" not in raw
    assert b"\r" not in raw
    assert raw.startswith(b"#!/usr/bin/env bash\n")


def test_dockerfile_agent_structure() -> None:
    df = DOCKERFILE_PATH.read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in df
    assert "PYTHONUTF8=1" in df
    assert "OPENBLAS_NUM_THREADS=1" in df
    assert "verifier/" in df
    assert "byoa/" in df
    assert "USER openrsi" in df
    assert "openrsi-cli" in df


def test_local_check_sh_runs_valid_non_ascii_fail_and_missing_args(tmp_path: Path) -> None:
    bash = _bash_exe()
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["OPENBLAS_NUM_THREADS"] = "1"

    non_ascii_dir = tmp_path / "中文目录_测试"
    non_ascii_dir.mkdir(parents=True)
    good_sol = non_ascii_dir / "sol_b4.py"
    good_sol.write_text(B4_LBFGS_SOLVER_CODE, encoding="utf-8")

    p_ok = subprocess.run(
        [bash, "byoa/openrsi-local-check.sh", "b4-sample-efficient-opt", str(good_sol)],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
    )
    assert p_ok.returncode == 0, p_ok.stdout + p_ok.stderr
    assert "passed: True" in p_ok.stdout

    bad_sol = tmp_path / "bad_b4.py"
    bad_sol.write_text("import numpy as np\ndef optimize(d, x0, g, max_calls=80):\n    return x0\n", encoding="utf-8")
    p_fail = subprocess.run(
        [bash, "byoa/openrsi-local-check.sh", "b4-sample-efficient-opt", str(bad_sol)],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
    )
    assert p_fail.returncode == 1
    assert "passed: False" in p_fail.stdout
    assert "traceback" not in p_fail.stderr.lower()

    p_missing = subprocess.run(
        [bash, "byoa/openrsi-local-check.sh"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert p_missing.returncode != 0
    assert "traceback" not in p_missing.stderr.lower()
    assert len(p_missing.stderr.strip()) > 0
