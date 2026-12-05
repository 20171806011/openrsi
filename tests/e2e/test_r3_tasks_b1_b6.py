"""R3 E2E tests for Features #6-#14: All 9+1 Calibrated Day-1 Tasks spanning B1-B6."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import REPO_ROOT, require_path

pytestmark = [pytest.mark.r3]


def _verify(
    require_verifier,
    make_envelope,
    task_id: str,
    code: str,
    track: str = "track_b_python",
    hmac_secret: str | None = None,
):
    from openrsi_verifier.engine import verify_submission
    from openrsi_verifier.models import SubmissionEnvelope

    env = SubmissionEnvelope.model_validate(make_envelope(task_id, code, track=track))
    return verify_submission(env, sandbox="subprocess_watchdog", hmac_secret=hmac_secret)


# ===========================================================================
# Feature #6: Task 1 — b1-kv-quant-2bit
# ===========================================================================


@pytest.mark.tier1
def test_T1_B1T1_kv_quant_pass(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", payloads.CODE_B1_KV_QUANT_2BIT_PASS)
    assert res.passed is True, res.sanitized_diagnostics
    assert res.failure_code == "NONE"


@pytest.mark.tier1
def test_T1_B1T1_kv_quant_exact_budget_boundary(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", payloads.CODE_B1_KV_QUANT_EXACT_BOUNDARY)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B1T1_kv_quant_metrics_exceed_thresholds(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", payloads.CODE_B1_KV_QUANT_2BIT_PASS)
    assert res.passed is True
    assert res.primary_score >= 0.90


@pytest.mark.tier1
def test_T1_B1T1_kv_quant_budget_report_bytes(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", payloads.CODE_B1_KV_QUANT_2BIT_PASS)
    assert res.passed is True
    assert any(isinstance(v, (int, float)) and v > 0 for v in res.budget_report.values())


@pytest.mark.tier1
def test_T1_B1T1_kv_quant_registry_entry(require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks = {s.task_id: s for s in registry.list_task_specs()}
    assert "b1-kv-quant-2bit" in tasks


@pytest.mark.tier2
def test_T2_B1T1_kv_quant_over_1_byte(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", payloads.CODE_B1_KV_QUANT_OVER_1_BYTE)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B1T1_kv_quant_unrotated_outlier_fail(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", payloads.CODE_B1_KV_QUANT_UNROTATED_FAIL)
    assert res.passed is False
    assert res.failure_code == "ACCURACY_BELOW_THRESHOLD"


@pytest.mark.tier2
def test_T2_B1T1_kv_quant_non_bytes_payload_rejected(require_verifier, make_envelope) -> None:
    bad = "def compress_keys(k): return [1, 2, 3]\ndef estimate_scores(p, q): return q\n"
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", bad)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B1T1_kv_quant_nan_scores_rejected(require_verifier, make_envelope) -> None:
    bad = (
        "import numpy as np\n"
        "def compress_keys(k): return b'\\x00'*16\n"
        "def estimate_scores(p, q): return np.full((len(q), 1024), np.nan)\n"
    )
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", bad)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B1T1_kv_quant_missing_entrypoint(require_verifier, make_envelope) -> None:
    bad = "def compress_keys(k): return b'\\x00'*16\n"
    res = _verify(require_verifier, make_envelope, "b1-kv-quant-2bit", bad)
    assert res.passed is False


# ===========================================================================
# Feature #7: Task 2 — b1-o1-assoc-recall
# ===========================================================================


@pytest.mark.tier1
def test_T1_B1T2_o1_assoc_recall_pass(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-o1-assoc-recall", payloads.CODE_B1_O1_ASSOC_RECALL_PASS)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B1T2_o1_assoc_recall_exact_65536_boundary(require_verifier, make_envelope, payloads) -> None:
    padded = (
        payloads.CODE_B1_O1_ASSOC_RECALL_PASS
        + "\n_orig_init = init_state\ndef init_state(d_k, d_v, seed=0):\n"
        "    s = _orig_init(d_k, d_v, seed)\n    return s + b'\\x00' * (65536 - len(s))\n"
        "_orig_upd = update_chunk\ndef update_chunk(state, K, V):\n"
        "    s = _orig_upd(state, K, V)\n    return s[:65536] if len(s) >= 65536 else s + b'\\x00' * (65536 - len(s))\n"
    )
    res = _verify(require_verifier, make_envelope, "b1-o1-assoc-recall", padded)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B1T2_o1_assoc_recall_cosine_and_acc_thresholds(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-o1-assoc-recall", payloads.CODE_B1_O1_ASSOC_RECALL_PASS)
    assert res.passed is True
    assert res.primary_score >= 0.88


@pytest.mark.tier1
def test_T1_B1T2_o1_assoc_recall_deterministic_replay(require_verifier, make_envelope, payloads) -> None:
    r1 = _verify(
        require_verifier,
        make_envelope,
        "b1-o1-assoc-recall",
        payloads.CODE_B1_O1_ASSOC_RECALL_PASS,
        hmac_secret="e2e-replay-secret",
    )
    r2 = _verify(
        require_verifier,
        make_envelope,
        "b1-o1-assoc-recall",
        payloads.CODE_B1_O1_ASSOC_RECALL_PASS,
        hmac_secret="e2e-replay-secret",
    )
    assert r1.primary_score == r2.primary_score


@pytest.mark.tier1
def test_T1_B1T2_o1_assoc_recall_registry_entry(require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks = {s.task_id: s for s in registry.list_task_specs()}
    assert "b1-o1-assoc-recall" in tasks


@pytest.mark.tier2
def test_T2_B1T2_o1_recall_init_overbudget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-o1-assoc-recall", payloads.CODE_B1_O1_ASSOC_RECALL_INIT_OVER)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B1T2_o1_recall_late_chunk_overbudget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-o1-assoc-recall", payloads.CODE_B1_O1_ASSOC_RECALL_LATE_CHUNK_OVER)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B1T2_o1_recall_naive_hebbian_fail(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-o1-assoc-recall", payloads.CODE_B1_O1_ASSOC_RECALL_NAIVE_HEBBIAN)
    assert res.passed is False
    assert res.failure_code == "ACCURACY_BELOW_THRESHOLD"


@pytest.mark.tier2
def test_T2_B1T2_o1_recall_nan_query_output_rejected(require_verifier, make_envelope) -> None:
    bad = (
        "import numpy as np\n"
        "def init_state(dk, dv, seed=0): return b'\\x00'*32\n"
        "def update_chunk(s, K, V): return s\n"
        "def query_state(s, Q): return np.full((len(Q), 64), np.nan)\n"
    )
    res = _verify(require_verifier, make_envelope, "b1-o1-assoc-recall", bad)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B1T2_o1_recall_missing_update_chunk(require_verifier, make_envelope) -> None:
    bad = "def init_state(dk, dv, seed=0): return b'\\x00'*32\ndef query_state(s, Q): return Q\n"
    res = _verify(require_verifier, make_envelope, "b1-o1-assoc-recall", bad)
    assert res.passed is False


# ===========================================================================
# Feature #8: Task 3 — b1-sparse-routing
# ===========================================================================


@pytest.mark.tier1
def test_T1_B1T3_sparse_routing_pass(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-sparse-routing", payloads.CODE_B1_SPARSE_ROUTING_PASS)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B1T3_sparse_routing_recall_threshold(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-sparse-routing", payloads.CODE_B1_SPARSE_ROUTING_PASS)
    assert res.passed is True
    assert res.primary_score >= 0.85


@pytest.mark.tier1
def test_T1_B1T3_sparse_routing_exact_index_and_k_budget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-sparse-routing", payloads.CODE_B1_SPARSE_ROUTING_PASS)
    assert res.passed is True
    assert res.budget_report


@pytest.mark.tier1
def test_T1_B1T3_sparse_routing_deterministic_replay(require_verifier, make_envelope, payloads) -> None:
    r1 = _verify(
        require_verifier,
        make_envelope,
        "b1-sparse-routing",
        payloads.CODE_B1_SPARSE_ROUTING_PASS,
        hmac_secret="e2e-replay-secret",
    )
    r2 = _verify(
        require_verifier,
        make_envelope,
        "b1-sparse-routing",
        payloads.CODE_B1_SPARSE_ROUTING_PASS,
        hmac_secret="e2e-replay-secret",
    )
    assert r1.primary_score == r2.primary_score


@pytest.mark.tier1
def test_T1_B1T3_sparse_routing_registry_entry(require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks = {s.task_id: s for s in registry.list_task_specs()}
    assert "b1-sparse-routing" in tasks


@pytest.mark.tier2
def test_T2_B1T3_sparse_routing_index_overbudget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-sparse-routing", payloads.CODE_B1_SPARSE_ROUTING_INDEX_OVER)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B1T3_sparse_routing_k_overbudget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-sparse-routing", payloads.CODE_B1_SPARSE_ROUTING_K_OVER)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B1T3_sparse_routing_oob_block_id(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-sparse-routing", payloads.CODE_B1_SPARSE_ROUTING_OOB)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B1T3_sparse_routing_duplicate_block_ids(require_verifier, make_envelope, payloads) -> None:
    dup_code = payloads.CODE_B1_SPARSE_ROUTING_PASS.replace(
        "return [int(i) for i in top_idx]",
        "return [0] * k_budget",
    )
    res = _verify(require_verifier, make_envelope, "b1-sparse-routing", dup_code)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B1T3_sparse_routing_mean_centroid_fail(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b1-sparse-routing", payloads.CODE_B1_SPARSE_ROUTING_MEAN_FAIL)
    assert res.passed is False
    assert res.failure_code == "ACCURACY_BELOW_THRESHOLD"


# ===========================================================================
# Feature #9: Task 4a & 4b — b1-theory-error-bound + b1-theory-error-bound-lean
# ===========================================================================


@pytest.mark.tier1
def test_T1_L01_exact_polytope_pass(require_verifier, make_envelope, payloads) -> None:
    code = payloads.make_b1_polytope_payload(168)
    res = _verify(require_verifier, make_envelope, "b1-theory-error-bound", code, track="track_a_exact")
    assert res.passed is True, res.sanitized_diagnostics
    assert res.primary_score <= 0.25 or res.metrics.get("variance", 0.0) <= 0.25


@pytest.mark.tier1
def test_T1_L02_exact_polytope_k256_boundary(require_verifier, make_envelope, payloads) -> None:
    code = payloads.make_b1_polytope_payload(256)
    res = _verify(require_verifier, make_envelope, "b1-theory-error-bound", code, track="track_a_exact")
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
@pytest.mark.lean4
def test_T1_L03_lean4_valid_proof(require_verifier, require_lean4, make_envelope, payloads) -> None:
    spec_path = REPO_ROOT / "registry" / "specs" / "b1-theory-error-bound-lean" / "Spec.lean"
    spec_text = spec_path.read_text(encoding="utf-8") if spec_path.exists() else None
    code = payloads.make_lean4_submission_for_spec(spec_text)
    res = _verify(require_verifier, make_envelope, "b1-theory-error-bound-lean", code, track="track_a_lean")
    assert res.passed is True, res.sanitized_diagnostics
    assert res.failure_code == "NONE"


@pytest.mark.tier1
@pytest.mark.lean4
def test_T1_L04_lean4_spec_sha256_lock_matches(require_verifier, require_lean4, make_envelope, payloads) -> None:
    spec_dir = REPO_ROOT / "registry" / "specs" / "b1-theory-error-bound-lean"
    if not (spec_dir / "Spec.lean").exists():
        # Check verifier bundled Spec.lean
        candidates = list((REPO_ROOT / "verifier").rglob("Spec.lean"))
        assert candidates, "Spec.lean missing"
        spec_file = candidates[0]
        sha_file = spec_file.with_name("Spec.lean.sha256")
    else:
        spec_file = spec_dir / "Spec.lean"
        sha_file = spec_dir / "Spec.lean.sha256"
    assert sha_file.exists()
    expected = sha_file.read_text(encoding="utf-8").strip().split()[0].lower()
    actual = hashlib.sha256(spec_file.read_bytes()).hexdigest().lower()
    assert actual == expected
    res = _verify(
        require_verifier,
        make_envelope,
        "b1-theory-error-bound-lean",
        payloads.make_lean4_submission_for_spec(spec_file.read_text(encoding="utf-8")),
        track="track_a_lean",
    )
    assert res.spec_sha256.lower() == actual


@pytest.mark.tier1
@pytest.mark.lean4
def test_T1_L05_lean4_allowed_axioms_clean(require_verifier, require_lean4, make_envelope, payloads) -> None:
    spec_candidates = list(REPO_ROOT.rglob("Spec.lean"))
    spec_text = spec_candidates[0].read_text(encoding="utf-8") if spec_candidates else None
    code = payloads.make_lean4_submission_for_spec(spec_text)
    res = _verify(require_verifier, make_envelope, "b1-theory-error-bound-lean", code, track="track_a_lean")
    assert res.passed is True
    assert res.failure_code == "NONE"


@pytest.mark.tier2
def test_T2_L01_exact_polytope_k257_overbudget(require_verifier, make_envelope, payloads) -> None:
    code = payloads.make_b1_polytope_payload(257)
    res = _verify(require_verifier, make_envelope, "b1-theory-error-bound", code, track="track_a_exact")
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
@pytest.mark.parametrize("mode", ["zero_vec", "break_cone", "use_float"])
def test_T2_L02_exact_polytope_invalid_certificates(mode: str, require_verifier, make_envelope, payloads) -> None:
    kwargs = {mode: True}
    code = payloads.make_b1_polytope_payload(168, **kwargs)
    res = _verify(require_verifier, make_envelope, "b1-theory-error-bound", code, track="track_a_exact")
    assert res.passed is False
    assert res.failure_code in {"EXACT_MISMATCH", "SCHEMA_INVALID", "BUDGET_EXCEEDED"}


@pytest.mark.tier2
@pytest.mark.lean4
@pytest.mark.parametrize(
    "banned",
    ["sorry", "admit", "axiom bad : False", "native_decide", "unsafe", "IO.println", "#eval 1"],
)
def test_T2_L03_lean4_lexical_ban_matrix(banned: str, require_verifier, require_lean4, make_envelope) -> None:
    code = (
        f"import Spec\nnamespace OpenRSI.B1Theory.Solution\n-- comment with {banned}\n"
        "theorem main_theorem : True := by\n  trivial\nend OpenRSI.B1Theory.Solution\n"
    )
    res = _verify(require_verifier, make_envelope, "b1-theory-error-bound-lean", code, track="track_a_lean")
    assert res.passed is False
    assert res.failure_code == "LEAN_LEXICAL_BAN"


@pytest.mark.tier2
@pytest.mark.lean4
def test_T2_L05_lean4_wrong_theorem_type(require_verifier, require_lean4, make_envelope, payloads) -> None:
    res = _verify(
        require_verifier,
        make_envelope,
        "b1-theory-error-bound-lean",
        payloads.CODE_B1_LEAN4_WRONG_TYPE,
        track="track_a_lean",
    )
    assert res.passed is False
    assert res.failure_code != "NONE"


@pytest.mark.tier2
@pytest.mark.lean4
def test_T2_L06_lean4_spec_tamper_mismatch(tmp_path: Path, deterministic_env, require_verifier, require_lean4, make_envelope, payloads) -> None:
    # Copy verifier + registry/specs to isolated temp dir and tamper Spec.lean.sha256
    spec_src = next(REPO_ROOT.rglob("Spec.lean"), None)
    assert spec_src is not None
    # Invoke verifier CLI/API with tampered spec override or copied workspace
    tmp_repo = tmp_path / "tamper_repo"
    shutil.copytree(REPO_ROOT / "verifier", tmp_repo / "verifier")
    if (REPO_ROOT / "registry").exists():
        shutil.copytree(REPO_ROOT / "registry", tmp_repo / "registry")
    for sha_p in tmp_repo.rglob("Spec.lean.sha256"):
        sha_p.write_text("0" * 64 + "\n", encoding="utf-8")
    env_doc = make_envelope(
        "b1-theory-error-bound-lean",
        payloads.make_lean4_submission_for_spec(spec_src.read_text(encoding="utf-8")),
        track="track_a_lean",
    )
    env_p = tmp_path / "env.json"
    out_p = tmp_path / "verdict.json"
    env_p.write_text(json.dumps(env_doc), encoding="utf-8")
    env = deterministic_env.copy()
    env["PYTHONPATH"] = str(tmp_repo / "verifier")
    proc = subprocess.run(
        [sys.executable, "-m", "openrsi_verifier.cli", "verify", "--envelope", str(env_p), "--out", str(out_p), "--sandbox", "subprocess_watchdog"],
        cwd=str(tmp_repo),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert out_p.exists()
    v = json.loads(out_p.read_text(encoding="utf-8"))
    assert v["passed"] is False
    assert v["failure_code"] == "LEAN_SPEC_MISMATCH"


# ===========================================================================
# Feature #10: Task 5 — b2-continual-update
# ===========================================================================


@pytest.mark.tier1
def test_T1_B2_continual_update_pass(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b2-continual-update", payloads.CODE_B2_CONTINUAL_PASS)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B2_avg_accuracy_and_forgetting_bounds(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b2-continual-update", payloads.CODE_B2_CONTINUAL_PASS)
    assert res.passed is True
    assert res.metrics["avg_accuracy"] >= 0.85
    assert res.metrics["backward_forgetting"] <= 0.05


@pytest.mark.tier1
def test_T1_B2_exact_42112_aux_boundary(require_verifier, make_envelope, payloads) -> None:
    exact_aux = (
        payloads.CODE_B2_CONTINUAL_PASS
        + "\n_orig_init = init_learner\ndef init_learner(d_in, d_out, seed=0):\n"
        "    w, a = _orig_init(d_in, d_out, seed)\n"
        "    return w, a + b'\\x00' * max(0, 42112 - len(a))\n"
        "_orig_ad = adapt_task\ndef adapt_task(weights, aux, task_oracle):\n"
        "    w, a = _orig_ad(weights, aux, task_oracle)\n"
        "    return w, a + b'\\x00' * max(0, 42112 - len(a))\n"
    )
    res = _verify(require_verifier, make_envelope, "b2-continual-update", exact_aux)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B2_deterministic_replay(require_verifier, make_envelope, payloads) -> None:
    r1 = _verify(
        require_verifier,
        make_envelope,
        "b2-continual-update",
        payloads.CODE_B2_CONTINUAL_PASS,
        hmac_secret="e2e-replay-secret",
    )
    r2 = _verify(
        require_verifier,
        make_envelope,
        "b2-continual-update",
        payloads.CODE_B2_CONTINUAL_PASS,
        hmac_secret="e2e-replay-secret",
    )
    assert r1.primary_score == r2.primary_score


@pytest.mark.tier1
def test_T1_B2_registry_entry(require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks = {s.task_id: s for s in registry.list_task_specs()}
    assert "b2-continual-update" in tasks


@pytest.mark.tier2
def test_T2_B2_aux_overbudget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b2-continual-update", payloads.CODE_B2_AUX_OVER)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B2_steps_overbudget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b2-continual-update", payloads.CODE_B2_STEPS_OVER)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B2_naive_sgd_forgetting_fail(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b2-continual-update", payloads.CODE_B2_NAIVE_SGD_FAIL)
    assert res.passed is False
    assert res.failure_code == "ACCURACY_BELOW_THRESHOLD"


@pytest.mark.tier2
def test_T2_B2_global_smuggle_blocked(require_verifier, make_envelope, payloads) -> None:
    smuggle = (
        "import numpy as np\nMEM = {}\n"
        "def init_learner(di, do, seed=0): return b'\\x00'*16, b'\\x00'*16\n"
        "def adapt_task(w, a, o): MEM['w'] = 1; return w, a\n"
        "def predict_task(w, X):\n"
        "    if 'w' in MEM: raise RuntimeError('leaked')\n"
        "    return np.zeros(len(X), dtype=np.int64)\n"
    )
    res = _verify(require_verifier, make_envelope, "b2-continual-update", smuggle)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B2_missing_predict_task(require_verifier, make_envelope) -> None:
    bad = "def init_learner(di, do, seed=0): return b'x', b'y'\ndef adapt_task(w, a, o): return w, a\n"
    res = _verify(require_verifier, make_envelope, "b2-continual-update", bad)
    assert res.passed is False


# ===========================================================================
# Feature #11: Task 6 — b3-deep-reasoning-loop
# ===========================================================================


@pytest.mark.tier1
def test_T1_B3_deep_reasoning_loop_pass(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b3-deep-reasoning-loop", payloads.CODE_B3_REASONING_PASS)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B3_solve_rate_threshold(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b3-deep-reasoning-loop", payloads.CODE_B3_REASONING_PASS)
    assert res.passed is True
    assert res.primary_score >= 0.90


@pytest.mark.tier1
def test_T1_B3_within_48_step_budget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b3-deep-reasoning-loop", payloads.CODE_B3_REASONING_PASS)
    assert res.passed is True
    assert res.budget_report


@pytest.mark.tier1
def test_T1_B3_deterministic_replay(require_verifier, make_envelope, payloads) -> None:
    r1 = _verify(
        require_verifier,
        make_envelope,
        "b3-deep-reasoning-loop",
        payloads.CODE_B3_REASONING_PASS,
        hmac_secret="e2e-replay-secret",
    )
    r2 = _verify(
        require_verifier,
        make_envelope,
        "b3-deep-reasoning-loop",
        payloads.CODE_B3_REASONING_PASS,
        hmac_secret="e2e-replay-secret",
    )
    assert r1.primary_score == r2.primary_score


@pytest.mark.tier1
def test_T1_B3_registry_entry(require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks = {s.task_id: s for s in registry.list_task_specs()}
    assert "b3-deep-reasoning-loop" in tasks


@pytest.mark.tier2
def test_T2_B3_step_oracle_49_overbudget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b3-deep-reasoning-loop", payloads.CODE_B3_ORACLE_49_OVER)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B3_blind_empty_fail(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b3-deep-reasoning-loop", payloads.CODE_B3_BLIND_FAIL)
    assert res.passed is False
    assert res.failure_code == "ACCURACY_BELOW_THRESHOLD"


@pytest.mark.tier2
def test_T2_B3_invalid_node_probe(require_verifier, make_envelope) -> None:
    bad = "def solve_reasoning_chain(meta, step_oracle):\n    step_oracle(-999999)\n    return []\n"
    res = _verify(require_verifier, make_envelope, "b3-deep-reasoning-loop", bad)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B3_forged_fake_path_fails(require_verifier, make_envelope) -> None:
    bad = "def solve_reasoning_chain(meta, step_oracle):\n    return [meta.get('start', 0), meta.get('goal', 99)]\n"
    res = _verify(require_verifier, make_envelope, "b3-deep-reasoning-loop", bad)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B3_missing_entrypoint(require_verifier, make_envelope) -> None:
    res = _verify(require_verifier, make_envelope, "b3-deep-reasoning-loop", "def wrong_fn(): pass\n")
    assert res.passed is False


# ===========================================================================
# Feature #12: Task 7 — b4-sample-efficient-opt
# ===========================================================================


@pytest.mark.tier1
def test_T1_B4_sample_efficient_opt_pass(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B4_relative_gap_threshold(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b4-sample-efficient-opt", payloads.CODE_B4_OPT_PASS)
    assert res.passed is True
    assert res.primary_score <= 1e-4 or res.metrics.get("rel_gap", 0.0) <= 1e-4


@pytest.mark.tier1
def test_T1_B4_exact_80_calls_boundary(require_verifier, make_envelope, payloads) -> None:
    exact80 = payloads.CODE_B4_OPT_PASS.replace(
        "return x",
        "while calls < max_calls:\n        grad_oracle(x)\n        calls += 1\n    return x",
    )
    res = _verify(require_verifier, make_envelope, "b4-sample-efficient-opt", exact80)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B4_deterministic_replay(require_verifier, make_envelope, payloads) -> None:
    r1 = _verify(
        require_verifier,
        make_envelope,
        "b4-sample-efficient-opt",
        payloads.CODE_B4_OPT_PASS,
        hmac_secret="e2e-replay-secret",
    )
    r2 = _verify(
        require_verifier,
        make_envelope,
        "b4-sample-efficient-opt",
        payloads.CODE_B4_OPT_PASS,
        hmac_secret="e2e-replay-secret",
    )
    assert r1.primary_score == r2.primary_score


@pytest.mark.tier1
def test_T1_B4_registry_entry(require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks = {s.task_id: s for s in registry.list_task_specs()}
    assert "b4-sample-efficient-opt" in tasks


@pytest.mark.tier2
def test_T2_B4_grad_oracle_81_overbudget(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b4-sample-efficient-opt", payloads.CODE_B4_ORACLE_81_OVER)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B4_nan_oracle_call_rejected(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b4-sample-efficient-opt", payloads.CODE_B4_NAN_CALL)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B4_inf_return_rejected(require_verifier, make_envelope) -> None:
    inf_code = "import numpy as np\ndef optimize(dim, x0, g, max_calls=80):\n    return np.full(dim, np.inf)\n"
    res = _verify(require_verifier, make_envelope, "b4-sample-efficient-opt", inf_code)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B4_stalled_gd_fail(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b4-sample-efficient-opt", payloads.CODE_B4_STALL_GD_FAIL)
    assert res.passed is False
    assert res.failure_code == "ACCURACY_BELOW_THRESHOLD"


@pytest.mark.tier2
def test_T2_B4_wrong_dimension_rejected(require_verifier, make_envelope) -> None:
    bad = "import numpy as np\ndef optimize(dim, x0, g, max_calls=80):\n    return np.zeros(dim + 3)\n"
    res = _verify(require_verifier, make_envelope, "b4-sample-efficient-opt", bad)
    assert res.passed is False


# ===========================================================================
# Feature #13: Task 8 — b5-length-extrapolation
# ===========================================================================


@pytest.mark.tier1
def test_T1_B5_length_extrapolation_pass(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b5-length-extrapolation", payloads.CODE_B5_LENGTH_EXTRAP_PASS)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B5_all_four_lengths_exceed_95_pct(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b5-length-extrapolation", payloads.CODE_B5_LENGTH_EXTRAP_PASS)
    assert res.passed is True
    assert res.primary_score >= 0.95


@pytest.mark.tier1
def test_T1_B5_exact_32768_model_boundary(require_verifier, make_envelope, payloads) -> None:
    padded = (
        payloads.CODE_B5_LENGTH_EXTRAP_PASS
        + "\n_orig_fit = fit\ndef fit(train_seqs, train_targets):\n"
        "    b = _orig_fit(train_seqs, train_targets)\n"
        "    return b + b' ' * max(0, 32768 - len(b))\n"
    )
    res = _verify(require_verifier, make_envelope, "b5-length-extrapolation", padded)
    assert res.passed is True, res.sanitized_diagnostics


@pytest.mark.tier1
def test_T1_B5_deterministic_replay(require_verifier, make_envelope, payloads) -> None:
    r1 = _verify(
        require_verifier,
        make_envelope,
        "b5-length-extrapolation",
        payloads.CODE_B5_LENGTH_EXTRAP_PASS,
        hmac_secret="e2e-replay-secret",
    )
    r2 = _verify(
        require_verifier,
        make_envelope,
        "b5-length-extrapolation",
        payloads.CODE_B5_LENGTH_EXTRAP_PASS,
        hmac_secret="e2e-replay-secret",
    )
    assert r1.primary_score == r2.primary_score


@pytest.mark.tier1
def test_T1_B5_registry_entry(require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks = {s.task_id: s for s in registry.list_task_specs()}
    assert "b5-length-extrapolation" in tasks


@pytest.mark.tier2
def test_T2_B5_model_over_32kb(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b5-length-extrapolation", payloads.CODE_B5_MODEL_OVER_32KB)
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B5_l16_memorizer_collapses_at_long_lengths(require_verifier, make_envelope, payloads) -> None:
    res = _verify(require_verifier, make_envelope, "b5-length-extrapolation", payloads.CODE_B5_MEMORIZER_FAIL)
    assert res.passed is False
    assert res.failure_code == "ACCURACY_BELOW_THRESHOLD"


@pytest.mark.tier2
def test_T2_B5_wrong_output_shape_rejected(require_verifier, make_envelope) -> None:
    bad = "import numpy as np\ndef fit(x, y): return b'{}'\ndef predict(m, x): return np.zeros(1)\n"
    res = _verify(require_verifier, make_envelope, "b5-length-extrapolation", bad)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B5_non_bytes_model_rejected(require_verifier, make_envelope) -> None:
    bad = "import numpy as np\ndef fit(x, y): return {'bad': 1}\ndef predict(m, x): return np.zeros(len(x))\n"
    res = _verify(require_verifier, make_envelope, "b5-length-extrapolation", bad)
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B5_missing_predict(require_verifier, make_envelope) -> None:
    bad = "def fit(x, y): return b'{}'\n"
    res = _verify(require_verifier, make_envelope, "b5-length-extrapolation", bad)
    assert res.passed is False


# ===========================================================================
# Feature #14: Task 9 — b6-low-rank-tensor
# ===========================================================================


@pytest.mark.tier1
def test_T1_B6_low_rank_tensor_pass(require_verifier, make_envelope, payloads) -> None:
    res = _verify(
        require_verifier,
        make_envelope,
        "b6-low-rank-tensor",
        payloads.PAYLOAD_B6_TENSOR_PASS_JSON,
        track="track_a_exact",
    )
    assert res.passed is True, res.sanitized_diagnostics
    assert res.failure_code == "NONE"


@pytest.mark.tier1
def test_T1_B6_all_three_shapes_zero_residual(require_verifier, make_envelope, payloads) -> None:
    res = _verify(
        require_verifier,
        make_envelope,
        "b6-low-rank-tensor",
        payloads.PAYLOAD_B6_TENSOR_PASS_JSON,
        track="track_a_exact",
    )
    assert res.passed is True
    assert res.budget_report


@pytest.mark.tier1
def test_T1_B6_rank_47_for_345_within_48_limit(require_verifier, make_envelope, payloads) -> None:
    doc = json.loads(payloads.PAYLOAD_B6_TENSOR_PASS_JSON)
    assert doc["3,4,5"]["rank"] == 47
    assert len(doc["3,4,5"]["U"][0]) == 47
    res = _verify(
        require_verifier,
        make_envelope,
        "b6-low-rank-tensor",
        payloads.PAYLOAD_B6_TENSOR_PASS_JSON,
        track="track_a_exact",
    )
    assert res.passed is True


@pytest.mark.tier1
def test_T1_B6_deterministic_verdict(require_verifier, make_envelope, payloads) -> None:
    r1 = _verify(
        require_verifier,
        make_envelope,
        "b6-low-rank-tensor",
        payloads.PAYLOAD_B6_TENSOR_PASS_JSON,
        track="track_a_exact",
        hmac_secret="e2e-replay-secret",
    )
    r2 = _verify(
        require_verifier,
        make_envelope,
        "b6-low-rank-tensor",
        payloads.PAYLOAD_B6_TENSOR_PASS_JSON,
        track="track_a_exact",
        hmac_secret="e2e-replay-secret",
    )
    assert r1.primary_score == r2.primary_score


@pytest.mark.tier1
def test_T1_B6_registry_entry(require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks = {s.task_id: s for s in registry.list_task_specs()}
    assert "b6-low-rank-tensor" in tasks


@pytest.mark.tier2
def test_T2_B6_float_eps_mismatch(require_verifier, make_envelope, payloads) -> None:
    bad = payloads.make_b6_tensor_payload(float_eps_perturb=True)
    res = _verify(require_verifier, make_envelope, "b6-low-rank-tensor", bad, track="track_a_exact")
    assert res.passed is False
    assert res.failure_code in {"EXACT_MISMATCH", "SCHEMA_INVALID"}


@pytest.mark.tier2
@pytest.mark.parametrize("shape_key", ["3,3,3", "3,4,5", "4,4,4"])
def test_T2_B6_rank_overbudget_by_shape(shape_key: str, require_verifier, make_envelope, payloads) -> None:
    # Over-rank 3,3,3 (R=24>23), 3,4,5 (with +2 cols -> R=49>48), 4,4,4 (R=50>49)
    doc = json.loads(payloads.PAYLOAD_B6_TENSOR_PASS_JSON)
    extra = 2 if shape_key == "3,4,5" else 1
    doc[shape_key]["rank"] += extra
    for m in ("U", "V", "W"):
        for row in doc[shape_key][m]:
            row.extend([0] * extra)
    res = _verify(require_verifier, make_envelope, "b6-low-rank-tensor", json.dumps(doc), track="track_a_exact")
    assert res.passed is False
    assert res.failure_code == "BUDGET_EXCEEDED"


@pytest.mark.tier2
def test_T2_B6_missing_shape_rejected(require_verifier, make_envelope, payloads) -> None:
    bad = payloads.make_b6_tensor_payload(drop_shape="3,4,5")
    res = _verify(require_verifier, make_envelope, "b6-low-rank-tensor", bad, track="track_a_exact")
    assert res.passed is False


@pytest.mark.tier2
def test_T2_B6_malformed_non_rational_string_rejected(require_verifier, make_envelope, payloads) -> None:
    doc = json.loads(payloads.PAYLOAD_B6_TENSOR_PASS_JSON)
    doc["3,3,3"]["U"][0][0] = "NaN"
    res = _verify(require_verifier, make_envelope, "b6-low-rank-tensor", json.dumps(doc), track="track_a_exact")
    assert res.passed is False
