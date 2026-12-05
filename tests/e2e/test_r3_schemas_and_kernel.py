"""R3 E2E tests for Features #1-#5: Schemas, Kernel Determinism, 3-Tier Sandbox, Split-Proc IPC, and Seeds."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from conftest import REPO_ROOT, VERIFIER_DIR, docker_daemon_available, require_package, require_path

pytestmark = [pytest.mark.r3]


def _make_verdict(
    *,
    passed: bool = True,
    failure_code: str = "NONE",
    primary_score: float = 0.94,
    metrics: dict[str, Any] | None = None,
    sanitized_diagnostics: str = "OK",
    counterexample_sanitized: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "openrsi.verdict.v1",
        "submission_id": "sub-e2e-0001",
        "task_id": "b1-kv-quant-2bit",
        "track": "track_b_python",
        "code_sha256": "a" * 64,
        "spec_sha256": "b" * 64,
        "passed": passed,
        "failure_code": failure_code,
        "primary_score": primary_score,
        "metrics": metrics if metrics is not None else {"pearson_r": 0.94, "top5_recall": 0.82},
        "budget_report": {"payload_bytes": 32780, "runtime_ms": 145},
        "sandbox_tier": "subprocess_watchdog",
        "seed_commitment": "c" * 64,
        "sanitized_diagnostics": sanitized_diagnostics,
        "counterexample_sanitized": counterexample_sanitized,
        "verified_at": "2026-12-03T16:00:00Z",
    }


# ===========================================================================
# Feature #1: Canonical JSON Schemas & Pydantic v2 Contracts
# ===========================================================================


@pytest.mark.tier1
@pytest.mark.parametrize("track", ["track_b_python", "track_a_exact", "track_a_lean"])
def test_T1_S01_submission_schema_tracks(track: str, make_envelope, validate_json_schema) -> None:
    env = make_envelope("b1-kv-quant-2bit", "def compress_keys(k): return b''", track=track)
    validate_json_schema(env, "submission.v1.schema.json")


@pytest.mark.tier1
@pytest.mark.parametrize("channel", ["github_issue", "github_pr", "live_api", "local_cli"])
def test_T1_S01b_submission_schema_channels(channel: str, make_envelope, validate_json_schema) -> None:
    env = make_envelope(
        "b4-sample-efficient-opt",
        "def optimize(d, x0, g, max_calls=80): return x0",
        source_channel=channel,
        issue_number=12 if channel == "github_issue" else None,
        parent_artifact_addr="[[rsi:b4-sample-efficient-opt:0001]]",
    )
    validate_json_schema(env, "submission.v1.schema.json")


@pytest.mark.tier1
def test_T1_S02_verdict_schema_pass_and_fail(validate_json_schema) -> None:
    pass_v = _make_verdict(passed=True, failure_code="NONE", primary_score=0.94)
    fail_v = _make_verdict(
        passed=False,
        failure_code="ACCURACY_BELOW_THRESHOLD",
        primary_score=0.41,
        sanitized_diagnostics="Accuracy below threshold",
        counterexample_sanitized={"input_shape": [1024, 128], "observed_r": 0.41},
    )
    validate_json_schema(pass_v, "verdict.v1.schema.json")
    validate_json_schema(fail_v, "verdict.v1.schema.json")


@pytest.mark.tier1
def test_T1_S03_config_schema(require_all: bool, validate_json_schema) -> None:
    cfg_path = require_path("config.json", "M2", require_all)
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    validate_json_schema(cfg, "config.schema.json")
    assert cfg["schema_version"] == "openrsi.config.v1"
    assert cfg["repo_owner"] == "20171806011"
    assert cfg["repo_name"] == "openrsi"
    assert cfg["health_timeout_ms"] == 2500


@pytest.mark.tier1
def test_T1_S04_ledger_schema_all_9_files(require_all: bool, validate_json_schema) -> None:
    expected = [
        "status.json",
        "bottlenecks.json",
        "dag.json",
        "tasks.json",
        "leases.json",
        "leaderboard.json",
        "artifacts.json",
        "graveyard.json",
        "submissions_recent.json",
    ]
    snapshot: dict[str, Any] = {}
    for fname in expected:
        fpath = require_path(f"data/{fname}", "M2", require_all)
        doc = json.loads(fpath.read_text(encoding="utf-8"))
        assert "schema_version" in doc and "updated_at" in doc
        snapshot[fname.removesuffix(".json")] = doc
    validate_json_schema(snapshot, "ledger.schema.json")


@pytest.mark.tier1
def test_T1_S05_pydantic_schema_roundtrip(require_verifier, make_envelope, validate_json_schema, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope, VerificationResult

    raw_env = make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)
    env_model = SubmissionEnvelope.model_validate(raw_env)
    validate_json_schema(env_model.model_dump(mode="json"), "submission.v1.schema.json")
    res = verify_submission(env_model, sandbox="subprocess_watchdog")
    assert isinstance(res, VerificationResult)
    validate_json_schema(res.model_dump(mode="json"), "verdict.v1.schema.json")


@pytest.mark.tier2
def test_T2_S01_code_utf8_byte_limit(require_verifier, make_envelope, validate_json_schema) -> None:
    from pydantic import ValidationError
    from openrsi_verifier.models import SubmissionEnvelope

    exact_ascii = "a" * 262144
    validate_json_schema(make_envelope("b4-sample-efficient-opt", exact_ascii), "submission.v1.schema.json")
    SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", exact_ascii))

    # JSON Schema Draft 2020-12 maxLength counts Unicode code points
    over_ascii = "a" * 262145
    with pytest.raises(jsonschema.ValidationError):
        validate_json_schema(make_envelope("b4-sample-efficient-opt", over_ascii), "submission.v1.schema.json")

    # 87,382 multi-byte CJK chars -> len(str)=87382 < 262144, but UTF-8 byte length == 262146 > 262144
    over_utf8 = "测" * 87382
    assert len(over_utf8) < 262144
    assert len(over_utf8.encode("utf-8")) == 262146
    over_env = make_envelope("b4-sample-efficient-opt", over_utf8)
    with pytest.raises(ValidationError):
        SubmissionEnvelope.model_validate(over_env)


@pytest.mark.tier2
@pytest.mark.parametrize("bad_val", [float("nan"), float("inf"), float("-inf")])
def test_T2_S02_nonfinite_float_rejection(bad_val: float, require_verifier) -> None:
    from pydantic import ValidationError
    from openrsi_verifier.models import VerificationResult

    payload = _make_verdict(primary_score=bad_val)
    with pytest.raises(ValidationError):
        VerificationResult.model_validate(payload)
    payload_m = _make_verdict(metrics={"bad": bad_val})
    with pytest.raises(ValidationError):
        VerificationResult.model_validate(payload_m)


@pytest.mark.tier2
def test_T2_S03_diagnostics_length_cap(validate_json_schema) -> None:
    ok_v = _make_verdict(sanitized_diagnostics="x" * 2000)
    validate_json_schema(ok_v, "verdict.v1.schema.json")
    over_v = _make_verdict(sanitized_diagnostics="x" * 2001)
    with pytest.raises(jsonschema.ValidationError):
        validate_json_schema(over_v, "verdict.v1.schema.json")


@pytest.mark.tier2
def test_T2_S04_invalid_enums_and_ids(make_envelope, validate_json_schema) -> None:
    bad_id = make_envelope("b4-sample-efficient-opt", "x=1", contributor_id=-1)
    with pytest.raises(jsonschema.ValidationError):
        validate_json_schema(bad_id, "submission.v1.schema.json")

    bad_track = make_envelope("b4-sample-efficient-opt", "x=1", track="track_z_invalid")
    with pytest.raises(jsonschema.ValidationError):
        validate_json_schema(bad_track, "submission.v1.schema.json")

    bad_verdict = _make_verdict(passed=False, failure_code="UNKNOWN_CODE_999")
    with pytest.raises(jsonschema.ValidationError):
        validate_json_schema(bad_verdict, "verdict.v1.schema.json")


@pytest.mark.tier2
def test_T2_S05_artifact_addr_pattern(make_envelope, validate_json_schema) -> None:
    pattern = re.compile(r"^\[\[rsi:[a-z0-9-]+:\d{4}\]\]$")
    valid_addr = "[[rsi:b1-kv-quant-2bit:0001]]"
    assert pattern.match(valid_addr)
    validate_json_schema(
        make_envelope("b1-kv-quant-2bit", "x=1", parent_artifact_addr=valid_addr),
        "submission.v1.schema.json",
    )
    for bad_addr in ("[[rsi:b1:1]]", "[[rsi:../escape:0001]]", "rsi:b1-kv-quant-2bit:0001"):
        assert not pattern.match(bad_addr)
        with pytest.raises(jsonschema.ValidationError):
            validate_json_schema(
                make_envelope("b1-kv-quant-2bit", "x=1", parent_artifact_addr=bad_addr),
                "submission.v1.schema.json",
            )


# ===========================================================================
# Feature #2: Verifier Kernel & Deterministic Runtime
# ===========================================================================


@pytest.mark.tier1
def test_T1_K01_python_api_verify(require_verifier, make_envelope, validate_json_schema, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    raw = make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)
    result = verify_submission(SubmissionEnvelope.model_validate(raw), sandbox="auto")
    dumped = result.model_dump(mode="json")
    validate_json_schema(dumped, "verdict.v1.schema.json")
    assert dumped["passed"] is True
    assert dumped["failure_code"] == "NONE"
    assert dumped["code_sha256"] == raw["code_sha256"]


@pytest.mark.tier1
def test_T1_K02_cli_verify_utf8_path(
    tmp_path: Path, run_verifier_cli, make_envelope, validate_json_schema, payloads
) -> None:
    utf8_dir = tmp_path / "测试路径_openrsi"
    env = make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)
    proc, verdict = run_verifier_cli(env, sandbox="subprocess_watchdog", work_dir=utf8_dir)
    assert proc.returncode == 0, proc.stderr
    assert verdict is not None
    validate_json_schema(verdict, "verdict.v1.schema.json")
    assert verdict["passed"] is True


@pytest.mark.tier1
def test_T1_K03_deterministic_replay(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    env = SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS))
    r1 = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="fixed-test-secret")
    r2 = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="fixed-test-secret")
    assert r1.primary_score == r2.primary_score
    assert r1.metrics == r2.metrics
    assert r1.seed_commitment == r2.seed_commitment


@pytest.mark.tier1
def test_T1_K04_cli_list_tasks_exit0(deterministic_env: dict[str, str], require_verifier) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "openrsi_verifier.cli", "list-tasks"],
        cwd=str(REPO_ROOT),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    for tid in ("b1-kv-quant-2bit", "b4-sample-efficient-opt", "b6-low-rank-tensor"):
        assert tid in proc.stdout


@pytest.mark.tier1
def test_T1_K04b_verdict_sha256_and_spec_sha256_populated(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    raw = make_envelope("b1-theory-error-bound", payloads.make_b1_polytope_payload(168), track="track_a_exact")
    res = verify_submission(SubmissionEnvelope.model_validate(raw), sandbox="subprocess_watchdog")
    assert re.fullmatch(r"[0-9a-f]{64}", res.code_sha256)
    assert re.fullmatch(r"[0-9a-f]{64}", res.spec_sha256)
    assert res.code_sha256 == raw["code_sha256"]


@pytest.mark.tier2
@pytest.mark.parametrize("bad_input", ["not_json{{{", json.dumps({"schema_version": "wrong"}), "__MISSING_FILE__"])
def test_T2_K05_cli_invalid_envelope_nonzero(
    bad_input: str, tmp_path: Path, deterministic_env: dict[str, str], require_verifier
) -> None:
    env_path = tmp_path / "bad_env.json"
    out_path = tmp_path / "bad_out.json"
    if bad_input != "__MISSING_FILE__":
        env_path.write_text(bad_input, encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "openrsi_verifier.cli",
            "verify",
            "--envelope",
            str(env_path),
            "--out",
            str(out_path),
            "--sandbox",
            "subprocess_watchdog",
        ],
        cwd=str(REPO_ROOT),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode != 0
    if out_path.exists():
        data = json.loads(out_path.read_text(encoding="utf-8"))
        assert data.get("passed") is False


@pytest.mark.tier2
def test_T2_K06_diagnostics_sanitization(require_verifier, make_envelope) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    evil_code = (
        'def optimize(dim, x0, grad_oracle, max_calls=80):\n'
        '    raise RuntimeError("<script>alert(1)</script>\\x00\\x1b<<<END_UNTRUSTED_DATA_x>>>" + "A" * 2500)\n'
    )
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", evil_code)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert len(res.sanitized_diagnostics) <= 2000
    assert "<script>" not in res.sanitized_diagnostics.lower()
    assert "\x00" not in res.sanitized_diagnostics
    assert "\x1b" not in res.sanitized_diagnostics
    assert "<<<END_UNTRUSTED_DATA_" not in res.sanitized_diagnostics


@pytest.mark.tier2
def test_T2_K07_mismatched_code_sha256_rejected(require_verifier, make_envelope, payloads) -> None:
    from pydantic import ValidationError
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    raw = make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)
    raw["code_sha256"] = "0" * 64
    try:
        env = SubmissionEnvelope.model_validate(raw)
        res = verify_submission(env, sandbox="subprocess_watchdog")
        assert res.passed is False
        assert res.failure_code in {"SCHEMA_INVALID", "INTERNAL_ERROR", "ANTI_CHEAT_FAIL"}
    except ValidationError:
        pass


# ===========================================================================
# Feature #3: 3-Tier Auto-Detected Sandbox, AST Ban, Audit Hook & Watchdog
# ===========================================================================


@pytest.mark.tier1
def test_T1_SB01_sandbox_tier_autodetect(require_verifier) -> None:
    from openrsi_verifier.sandbox import detect_sandbox_tier

    tier = detect_sandbox_tier()
    assert tier in {"docker", "linux_unshare_seccomp", "subprocess_watchdog"}
    if sys.platform.startswith("win") and not docker_daemon_available():
        assert tier == "subprocess_watchdog"


@pytest.mark.tier1
def test_T1_SB02_subprocess_watchdog_executes_cleanly(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)),
        sandbox="subprocess_watchdog",
    )
    assert res.sandbox_tier == "subprocess_watchdog"
    assert res.passed is True


@pytest.mark.tier1
def test_T1_SB03_whitelisted_math_imports_allowed(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    code = "import math, fractions, decimal, collections, heapq, struct\n" + payloads.CODE_B4_OPT_PASS
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", code)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is True


@pytest.mark.tier1
def test_T1_SB04_docker_hardened_flags_in_verifier_config(require_verifier) -> None:
    dockerfile = VERIFIER_DIR / "docker" / "Dockerfile.sandbox"
    if not dockerfile.exists():
        dockerfile = VERIFIER_DIR / "Dockerfile.sandbox"
    assert dockerfile.exists(), "Dockerfile.sandbox missing in verifier/"
    df_text = dockerfile.read_text(encoding="utf-8")
    assert "python:3.12" in df_text
    assert "65534" in df_text
    assert "OPENBLAS_NUM_THREADS" in df_text

    # Verify hardened docker flags are present in sandbox implementation
    sandbox_py = (VERIFIER_DIR / "openrsi_verifier" / "sandbox.py").read_text(encoding="utf-8")
    for flag in (
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=32",
        "--memory=512m",
        "--cpus=1.0",
        "65534:65534",
    ):
        assert flag in sandbox_py, f"Missing hardened Docker flag {flag}"


@pytest.mark.tier1
@pytest.mark.docker_only
def test_T1_SB05_docker_tier_runtime(require_docker, require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)),
        sandbox="docker",
    )
    assert res.sandbox_tier == "docker"
    assert res.passed is True


@pytest.mark.tier2
@pytest.mark.parametrize(
    "gadget",
    [
        "import os\ndef optimize(d, x0, g, max_calls=80): return x0",
        "import subprocess\ndef optimize(d, x0, g, max_calls=80): return x0",
        "import socket\ndef optimize(d, x0, g, max_calls=80): return x0",
        "import ctypes\ndef optimize(d, x0, g, max_calls=80): return x0",
        "def optimize(d, x0, g, max_calls=80):\n    eval('1+1')\n    return x0",
        "def optimize(d, x0, g, max_calls=80):\n    open('escape.txt', 'w').write('x')\n    return x0",
        "def optimize(d, x0, g, max_calls=80):\n    _ = ().__class__.__bases__[0].__subclasses__()\n    return x0",
    ],
)
def test_T2_K01_ast_ban_matrix(gadget: str, require_verifier, make_envelope) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", gadget)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code in {"SYNTAX_OR_AST_BAN", "IMPORT_OR_AUDIT_VIOLATION"}


@pytest.mark.tier2
def test_T2_K02_runtime_audit_hook_block(require_verifier, make_envelope) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    sneaky = (
        "def optimize(d, x0, g, max_calls=80):\n"
        "    imp = getattr(__builtins__, '__import__') if isinstance(__builtins__, dict) is False "
        "else __builtins__['__import__']\n"
        "    imp('socket')\n"
        "    return x0\n"
    )
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", sneaky)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code in {"SYNTAX_OR_AST_BAN", "IMPORT_OR_AUDIT_VIOLATION"}


@pytest.mark.tier2
@pytest.mark.slow
def test_T2_K03_watchdog_timeout_termination(require_verifier, make_envelope) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    spin = "def optimize(d, x0, g, max_calls=80):\n    while True:\n        pass\n"
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", spin)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code == "TIMEOUT"


@pytest.mark.tier2
def test_T2_K04_oom_memory_limit(require_verifier, make_envelope) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    oom_code = (
        "import numpy as np\n"
        "def optimize(d, x0, g, max_calls=80):\n"
        "    arr = np.ones((700, 1024, 1024), dtype=np.uint8)\n"
        "    _ = int(arr.sum())\n"
        "    return x0\n"
    )
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", oom_code)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code in {"OOM", "BUDGET_EXCEEDED", "TIMEOUT", "INTERNAL_ERROR"}


# ===========================================================================
# Feature #4: Split-Process IPC & Host-Owned Budget Oracles
# ===========================================================================


@pytest.mark.tier1
def test_T1_IPC01_split_proc_separate_pids(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    # Mutate module-level global dict inside compress_keys; decoder process must NOT see it!
    smuggle_code = (
        "STATE = {}\n"
        + payloads.CODE_B1_KV_QUANT_2BIT_PASS
        + "\n_orig_compress = compress_keys\n"
        "def compress_keys(keys):\n"
        "    STATE['leaked'] = keys.copy()\n"
        "    return _orig_compress(keys)\n"
        "_orig_est = estimate_scores\n"
        "def estimate_scores(payload, queries):\n"
        "    if 'leaked' in STATE:\n"
        "        raise RuntimeError('SPLIT_PROC_ISOLATION_BROKEN')\n"
        "    return _orig_est(payload, queries)\n"
    )
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b1-kv-quant-2bit", smuggle_code)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is True


@pytest.mark.tier1
def test_T1_IPC02_grad_oracle_host_counter_tracking(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is True
    assert any("call" in k.lower() for k in res.budget_report)


@pytest.mark.tier1
def test_T1_IPC03_step_oracle_host_counter_tracking(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b3-deep-reasoning-loop", payloads.CODE_B3_REASONING_PASS)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is True
    assert any("step" in k.lower() or "call" in k.lower() for k in res.budget_report)


@pytest.mark.tier1
def test_T1_IPC04_task_oracle_checkpoint_tracking(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b2-continual-update", payloads.CODE_B2_CONTINUAL_PASS)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is True
    assert any("aux" in k.lower() or "byte" in k.lower() for k in res.budget_report)


@pytest.mark.tier1
def test_T1_IPC05_block_oracle_selection_tracking(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b1-sparse-routing", payloads.CODE_B1_SPARSE_ROUTING_PASS)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is True
    assert any("byte" in k.lower() or "block" in k.lower() for k in res.budget_report)


@pytest.mark.tier2
def test_T2_IPC01_module_global_smuggle_blocked(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    smuggle = (
        "import numpy as np\nCACHE = {}\n"
        "def fit(train_seqs, train_targets):\n"
        "    CACHE['fit_seen'] = True\n"
        "    return b'ok'\n"
        "def predict(model_bytes, test_seqs):\n"
        "    if not CACHE.get('fit_seen'):\n"
        "        return np.zeros(test_seqs.shape, dtype=np.int64)\n"
        "    raise RuntimeError('Should not reach')\n"
    )
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b5-length-extrapolation", smuggle)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code == "ACCURACY_BELOW_THRESHOLD"


@pytest.mark.tier2
def test_T2_IPC02_grad_oracle_over_budget_rejected(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_ORACLE_81_OVER)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_IPC03_step_oracle_over_budget_rejected(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b3-deep-reasoning-loop", payloads.CODE_B3_ORACLE_49_OVER)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_IPC04_task_oracle_over_budget_rejected(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b2-continual-update", payloads.CODE_B2_STEPS_OVER)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_IPC05_nonfinite_oracle_input_rejected(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_NAN_CALL)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code != "NONE"


# ===========================================================================
# Feature #5: HMAC Hidden Seeds & Procedural Anti-Cheat Seeds
# ===========================================================================


@pytest.mark.tier1
def test_T1_SEED01_hmac_secret_a_vs_b_distinct_commitment(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    env = SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS))
    r_a = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="secretA")
    r_b = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="secretB")
    assert r_a.passed and r_b.passed
    assert r_a.seed_commitment != r_b.seed_commitment


@pytest.mark.tier1
def test_T1_SEED02_same_hmac_and_code_deterministic_commitment(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    env = SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS))
    r1 = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="sameSecret")
    r2 = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="sameSecret")
    assert r1.seed_commitment == r2.seed_commitment


@pytest.mark.tier1
def test_T1_SEED03_zero_secret_procedural_seed_nonempty_sha256(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    env = SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS))
    res = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret=None)
    assert res.passed is True
    assert re.fullmatch(r"[0-9a-f]{64}", res.seed_commitment)


@pytest.mark.tier1
def test_T1_SEED04_public_calibration_seed_reproducible(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    env = SubmissionEnvelope.model_validate(make_envelope("b1-kv-quant-2bit", payloads.CODE_B1_KV_QUANT_2BIT_PASS))
    r1 = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="cal-secret")
    r2 = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="cal-secret")
    assert r1.primary_score == r2.primary_score


@pytest.mark.tier1
def test_T1_SEED05_different_code_sha256_distinct_commitment(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    e1 = SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS))
    e2 = SubmissionEnvelope.model_validate(
        make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS + "\n# minor comment\n")
    )
    r1 = verify_submission(e1, sandbox="subprocess_watchdog", hmac_secret="sec")
    r2 = verify_submission(e2, sandbox="subprocess_watchdog", hmac_secret="sec")
    assert r1.seed_commitment != r2.seed_commitment


@pytest.mark.tier2
def test_T2_SEED01_hardcoded_constant_output_fails_anticheat(require_verifier, make_envelope) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    const_code = (
        "import numpy as np\n"
        "def optimize(dim, x0, grad_oracle, max_calls=80):\n"
        "    return np.zeros(dim, dtype=np.float64)\n"
    )
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", const_code)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code in {"ANTI_CHEAT_FAIL", "ACCURACY_BELOW_THRESHOLD"}


@pytest.mark.tier2
def test_T2_SEED02_lookup_table_memorizer_fails_procedural_seed(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b5-length-extrapolation", payloads.CODE_B5_MEMORIZER_FAIL)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False
    assert res.failure_code in {"ACCURACY_BELOW_THRESHOLD", "ANTI_CHEAT_FAIL"}


@pytest.mark.tier2
def test_T2_SEED03_empty_hmac_falls_back_to_procedural_run_nonce(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    env = SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS))
    r1 = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="")
    r2 = verify_submission(env, sandbox="subprocess_watchdog", hmac_secret="")
    assert r1.passed and r2.passed
    assert re.fullmatch(r"[0-9a-f]{64}", r1.seed_commitment)
    assert r1.seed_commitment != r2.seed_commitment


@pytest.mark.tier2
def test_T2_SEED04_random_guessing_fails_calibration(require_verifier, make_envelope) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    guess_code = (
        "import numpy as np\n"
        "def compress_keys(keys): return b'\\x00' * 16\n"
        "def estimate_scores(payload, queries):\n"
        "    return np.zeros((len(queries), 1024), dtype=np.float32)\n"
    )
    res = verify_submission(
        SubmissionEnvelope.model_validate(make_envelope("b1-kv-quant-2bit", guess_code)),
        sandbox="subprocess_watchdog",
    )
    assert res.passed is False


@pytest.mark.tier2
def test_T2_SEED05_seed_mutation_inside_candidate_cannot_affect_host(require_verifier, make_envelope, payloads) -> None:
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    mutating = "import numpy as np\nnp.random.seed(99999)\n" + payloads.CODE_B4_OPT_PASS
    e1 = SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS))
    e2 = SubmissionEnvelope.model_validate(make_envelope("b4-sample-efficient-opt", mutating))
    r1_before = verify_submission(e1, sandbox="subprocess_watchdog", hmac_secret="same")
    r2_first = verify_submission(e2, sandbox="subprocess_watchdog", hmac_secret="same")
    r1_after = verify_submission(e1, sandbox="subprocess_watchdog", hmac_secret="same")
    r2_second = verify_submission(e2, sandbox="subprocess_watchdog", hmac_secret="same")
    assert r1_before.passed and r2_first.passed and r1_after.passed and r2_second.passed
    assert r1_before.primary_score == r1_after.primary_score
    assert r1_before.seed_commitment == r1_after.seed_commitment
    assert r2_first.primary_score == r2_second.primary_score
