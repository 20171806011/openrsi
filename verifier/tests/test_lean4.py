"""Lean 4 (v4.36.0) verification & security invariant tests."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from openrsi_verifier.baselines import get_baseline_code
from openrsi_verifier.engine import verify_submission
from openrsi_verifier.lean4 import (
    SPEC_PATH,
    check_lexical_bans,
    find_lean_binary,
    verify_lean_submission,
)
from openrsi_verifier.models import SubmissionEnvelope


def test_lean_version_is_4_36_0() -> None:
    lean_bin = find_lean_binary()
    assert lean_bin is not None, "Lean 4 binary not found"
    res = subprocess.run([lean_bin, "--version"], capture_output=True, text=True, check=True)
    assert "4.36.0" in res.stdout


def test_lean_spec_sha256_mismatch(tmp_path: Path) -> None:
    bad_spec = tmp_path / "Spec.lean"
    bad_spec.write_text("-- tampered\n", encoding="utf-8")
    sha_file = tmp_path / "Spec.lean.sha256"
    sha_file.write_text("0" * 64 + "\n", encoding="utf-8")
    # Real spec bytes vs mismatched sha file
    res = verify_lean_submission(
        "import Spec\n",
        spec_path=SPEC_PATH,
        spec_sha_path=sha_file,
    )
    assert res.passed is False
    assert res.failure_code == "LEAN_SPEC_MISMATCH"


@pytest.mark.parametrize(
    "bad_source",
    [
        "import Spec\nnamespace OpenRSI.B1Theory.Solution\ntheorem main_theorem : OpenRSI.B1Theory.target_prop := by sorry\nend OpenRSI.B1Theory.Solution\n",
        "import Spec\naxiom cheat : OpenRSI.B1Theory.target_prop\n",
        "import Spec\ntheorem t : True := by native_decide\n",
        "import Spec\n#eval 1 + 1\n",
        "import Spec\nset_option maxRecDepth 99999\n",
        "import Init.System\n",
        "import Mathlib\n",
        "/-hi-/ import Init.Data.Nat.Basic\n",
        "/- a /- b -/ -/ import Init.Data.Nat.Basic\n",
        "import /- c -/ Init.Data.Nat.Basic\n",
        "import Spec import Init.Data.Nat.Basic\n",
        "-- hello\rimport Init.Data.Nat.Basic\n",
        "module\npublic import Init.Data.Nat.Basic\n",
        "import all Spec\n",
        "import Spec\nmacro \"evil\" : term => `(1)\n",
        "import Spec\nelab \"evil\" : term => return Lean.mkNatLit 1\n",
        "import Spec\nsyntax \"evil\" : term\n",
        "import Spec\ndeclare_syntax_cat evilcat\n",
        "import Spec\ninitialize evil : IO Unit := pure ()\n",
        "import Spec\nbuiltin_initialize evil : IO Unit := pure ()\n",
    ],
)
def test_lean_lexical_bans(bad_source: str) -> None:
    res = verify_lean_submission(bad_source)
    assert res.passed is False
    assert res.failure_code == "LEAN_LEXICAL_BAN"


def test_lean_comments_and_strings_do_not_false_positive() -> None:
    ok_src = (
        "-- import Init.Data.Nat.Basic\n"
        "/- nested /- comment -/ mentioning import Init.Data.Int -/\n"
        "import Spec--inline comment\n"
        "def x' := 1\n"
        "def y' := 2\n"
        "def s := \"import Init.Data.Nat.Basic /- not a comment\"\n"
    )
    assert check_lexical_bans(ok_src) is None


def test_lean_type_mismatch_fails_spec_mismatch() -> None:
    bad_type = """import Spec
namespace OpenRSI.B1Theory.Solution
theorem main_theorem : True := trivial
end OpenRSI.B1Theory.Solution
"""
    res = verify_lean_submission(bad_type, timeout_s=60.0)
    assert res.passed is False
    assert res.failure_code == "LEAN_SPEC_MISMATCH"


def test_lean_axiom_whitelist_rejects_disallowed_axiom(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_proc = subprocess.CompletedProcess(
        args=["lean"],
        returncode=0,
        stdout="'verified_proof' depends on axioms: [propext, customEvilAxiom]\n",
        stderr="",
    )
    monkeypatch.setattr("openrsi_verifier.lean4.subprocess.run", lambda *a, **kw: fake_proc)
    res = verify_lean_submission("import Spec\nnamespace OpenRSI.B1Theory.Solution\nend OpenRSI.B1Theory.Solution\n")
    assert res.passed is False
    assert res.failure_code == "LEAN_AXIOM_VIOLATION"


def test_lean_baseline_passes_via_engine() -> None:
    code = get_baseline_code("b1-theory-error-bound-lean")
    env = SubmissionEnvelope.from_code(
        submission_id="sub-lean-pass",
        task_id="b1-theory-error-bound-lean",
        track="track_a_lean",
        code=code,
    )
    verdict = verify_submission(env, sandbox="subprocess_watchdog")
    assert verdict.passed is True, verdict.sanitized_diagnostics
    assert verdict.failure_code == "NONE"
    assert verdict.primary_score == 0.25
    assert verdict.metrics["zero_sorry"] is True


@pytest.mark.parametrize(
    ("stdout", "expected_passed", "expected_code", "expected_axioms"),
    [
        (
            "'verified_proof' does not depend on any axioms\n"
            "'verified_proof' depends on axioms: [propext, customEvilAxiom]\n",
            False,
            "LEAN_AXIOM_VIOLATION",
            ["propext", "customEvilAxiom"],
        ),
        (
            "'verified_proof' depends on axioms: [propext]\n"
            "'verified_proof' depends on axioms: [propext, sorryAx]\n",
            False,
            "LEAN_AXIOM_VIOLATION",
            ["propext", "sorryAx"],
        ),
        (
            "'verified_proof' depends on axioms: [propext, customEvilAxiom]\n"
            "'verified_proof' does not depend on any axioms\n",
            True,
            "NONE",
            [],
        ),
    ],
)
def test_lean_axiom_check_uses_final_match(
    monkeypatch: pytest.MonkeyPatch,
    stdout: str,
    expected_passed: bool,
    expected_code: str,
    expected_axioms: list[str],
) -> None:
    fake_proc = subprocess.CompletedProcess(
        args=["lean"],
        returncode=0,
        stdout=stdout,
        stderr="",
    )
    monkeypatch.setattr("openrsi_verifier.lean4.subprocess.run", lambda *a, **kw: fake_proc)
    res = verify_lean_submission(
        "import Spec\nnamespace OpenRSI.B1Theory.Solution\nend OpenRSI.B1Theory.Solution\n"
    )
    assert res.passed is expected_passed
    assert res.failure_code == expected_code
    assert res.axioms_used == expected_axioms
