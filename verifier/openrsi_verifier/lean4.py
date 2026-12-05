"""Zero-Mathlib Lean 4 (v4.36.0) verification runner with SHA-256 spec lock and axiom whitelist."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from openrsi_verifier.models import FailureCode

SPEC_DIR = Path(__file__).resolve().parent / "specs" / "b1_theory_error_bound"
SPEC_PATH = SPEC_DIR / "Spec.lean"
SPEC_SHA_PATH = SPEC_DIR / "Spec.lean.sha256"

ALLOWED_AXIOMS: frozenset[str] = frozenset({"propext", "Classical.choice", "Quot.sound"})

LEXICAL_BAN_RE = re.compile(
    r"\b(sorry|admit|axiom|opaque|unsafe|partial|implemented_by|extern|csimp|"
    r"native_decide|ofReduceBool|ofReduceNat|trustCompiler|Elab|Meta|IO|System|"
    r"dbg_trace|set_option|macro|macro_rules|elab|elab_rules|syntax|declare_syntax_cat|"
    r"initialize|builtin_initialize)\b"
    r"|#eval\b|#reduce\b|import\s+Mathlib|\bLean\.",
    re.ASCII,
)

_ANY_IMPORT_RE = re.compile(r"\bimport(?:\s+([^\s;]+))?")


def _strip_lean_comments_and_strings(code: str) -> str:
    """Replace Lean comments (-- and nested /- ... -/) and string/char literals with spaces."""
    out: list[str] = []
    n = len(code)
    i = 0
    block_depth = 0
    while i < n:
        if block_depth > 0:
            if i + 1 < n and code[i] == "/" and code[i + 1] == "-":
                block_depth += 1
                out.append("  ")
                i += 2
            elif i + 1 < n and code[i] == "-" and code[i + 1] == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            else:
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue

        if i + 1 < n and code[i] == "-" and code[i + 1] == "-":
            out.append(" ")
            i += 2
            while i < n and code[i] not in ("\n", "\r"):
                i += 1
            continue

        if i + 1 < n and code[i] == "/" and code[i + 1] == "-":
            block_depth = 1
            out.append("  ")
            i += 2
            continue

        if code[i] == '"':
            out.append(" ")
            i += 1
            while i < n:
                if code[i] == "\\":
                    i += 2
                elif code[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue

        if code[i] == "'":
            prev_ch = code[i - 1] if i > 0 else ""
            if not (prev_ch.isalnum() or prev_ch in ("_", "'")):
                if i + 2 < n and code[i + 1] == "\\":
                    j = i + 2
                    if j < n:
                        j += 1
                        while j < n and j - i <= 8 and code[j] not in ("'", "\n", "\r"):
                            j += 1
                        if j < n and code[j] == "'":
                            out.append(" ")
                            i = j + 1
                            continue
                elif i + 2 < n and code[i + 1] not in ("'", "\n", "\r", "\\") and code[i + 2] == "'":
                    out.append(" ")
                    i += 3
                    continue

        out.append(code[i])
        i += 1
    return "".join(out)

AXIOM_CHECK_LEAN = """import Spec
import Submission

def verified_prop : Prop := OpenRSI.B1Theory.target_prop
theorem verified_proof : verified_prop := OpenRSI.B1Theory.Solution.main_theorem

#print axioms verified_proof
"""

_AXIOMS_ANY_RE = re.compile(
    r"^'verified_proof'\s+(?:"
    r"(?P<none>does\s+not\s+depend\s+on\s+any\s+axioms)"
    r"|depends\s+on\s+axioms:\s*\[(?P<list>[^\]]+)\]"
    r")\s*$",
    re.MULTILINE,
)


@dataclass
class LeanVerifyResult:
    passed: bool
    failure_code: FailureCode
    spec_sha256: str
    axioms_used: list[str]
    runtime_ms: float
    diagnostics: str


def find_lean_binary() -> str | None:
    """Locate lean executable (checking env override, PATH, and standard Windows/POSIX elan paths)."""
    env_bin = os.environ.get("OPENRSI_LEAN_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    on_path = shutil.which("lean")
    if on_path:
        return on_path
    candidates = [
        Path(r"C:\lean4\elan\bin\lean.exe"),
        Path.home() / ".elan" / "bin" / ("lean.exe" if os.name == "nt" else "lean"),
    ]
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def get_pinned_spec_sha256() -> str:
    return SPEC_SHA_PATH.read_text(encoding="utf-8").strip().lower()


def check_lexical_bans(code: str) -> str | None:
    """Return reason string if submission contains banned Lean tokens/imports, else None."""
    if not code or not code.strip():
        return "Empty Lean submission"
    if "\ufeff" in code or "\x00" in code:
        return "BOM or NUL byte is forbidden in Submission.lean"
    m = LEXICAL_BAN_RE.search(code)
    if m:
        return f"Banned Lean token detected: {m.group(0)!r}"
    stripped = _strip_lean_comments_and_strings(code)
    for imp in _ANY_IMPORT_RE.finditer(stripped):
        mod = (imp.group(1) or "").strip()
        if mod != "Spec":
            return f"Forbidden import {mod!r}; only 'import Spec' is allowed"
    return None


def verify_lean_submission(
    submission_code: str,
    *,
    timeout_s: float = 150.0,
    spec_path: Path = SPEC_PATH,
    spec_sha_path: Path = SPEC_SHA_PATH,
) -> LeanVerifyResult:
    """Verify a Lean 4 Submission.lean against locked Spec.lean."""
    t0 = time.monotonic()

    try:
        expected_sha = spec_sha_path.read_text(encoding="utf-8").strip().lower()
        spec_bytes = spec_path.read_bytes()
    except OSError as exc:
        return LeanVerifyResult(
            passed=False,
            failure_code="LEAN_SPEC_MISMATCH",
            spec_sha256="0" * 64,
            axioms_used=[],
            runtime_ms=(time.monotonic() - t0) * 1000.0,
            diagnostics=f"Unable to read Spec.lean: {exc}",
        )

    actual_sha = hashlib.sha256(spec_bytes).hexdigest().lower()
    if actual_sha != expected_sha:
        return LeanVerifyResult(
            passed=False,
            failure_code="LEAN_SPEC_MISMATCH",
            spec_sha256=actual_sha,
            axioms_used=[],
            runtime_ms=(time.monotonic() - t0) * 1000.0,
            diagnostics=f"Spec.lean SHA-256 mismatch: expected {expected_sha}, got {actual_sha}",
        )

    ban_reason = check_lexical_bans(submission_code)
    if ban_reason is not None:
        return LeanVerifyResult(
            passed=False,
            failure_code="LEAN_LEXICAL_BAN",
            spec_sha256=actual_sha,
            axioms_used=[],
            runtime_ms=(time.monotonic() - t0) * 1000.0,
            diagnostics=ban_reason,
        )

    lean_bin = find_lean_binary()
    if lean_bin is None:
        return LeanVerifyResult(
            passed=False,
            failure_code="INTERNAL_ERROR",
            spec_sha256=actual_sha,
            axioms_used=[],
            runtime_ms=(time.monotonic() - t0) * 1000.0,
            diagnostics="Lean 4 executable not found",
        )

    with tempfile.TemporaryDirectory(prefix="openrsi_lean_") as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "Spec.lean").write_bytes(spec_bytes)
        (tmp_path / "Submission.lean").write_bytes(submission_code.encode("utf-8"))
        (tmp_path / "AxiomCheck.lean").write_bytes(AXIOM_CHECK_LEAN.encode("utf-8"))

        env = dict(os.environ)
        env["LEAN_PATH"] = str(tmp_path)
        env["PYTHONUTF8"] = "1"

        try:
            r1 = subprocess.run(
                [lean_bin, "--root=.", "-o", "Spec.olean", "Spec.lean"],
                cwd=str(tmp_path),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
            if r1.returncode != 0:
                return LeanVerifyResult(
                    passed=False,
                    failure_code="LEAN_SPEC_MISMATCH",
                    spec_sha256=actual_sha,
                    axioms_used=[],
                    runtime_ms=(time.monotonic() - t0) * 1000.0,
                    diagnostics=f"Spec.lean compilation failed: {(r1.stderr or r1.stdout)[:1000]}",
                )

            rem = max(5.0, timeout_s - (time.monotonic() - t0))
            r2 = subprocess.run(
                [lean_bin, "--root=.", "-o", "Submission.olean", "Submission.lean"],
                cwd=str(tmp_path),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=rem,
                check=False,
            )
            if r2.returncode != 0:
                err_txt = (r2.stderr or "") + "\n" + (r2.stdout or "")
                fcode: FailureCode = (
                    "LEAN_AXIOM_VIOLATION" if "sorry" in err_txt.lower() else "SYNTAX_OR_AST_BAN"
                )
                return LeanVerifyResult(
                    passed=False,
                    failure_code=fcode,
                    spec_sha256=actual_sha,
                    axioms_used=[],
                    runtime_ms=(time.monotonic() - t0) * 1000.0,
                    diagnostics=f"Submission.lean failed: {err_txt.strip()[:1200]}",
                )

            rem = max(5.0, timeout_s - (time.monotonic() - t0))
            r3 = subprocess.run(
                [lean_bin, "--root=.", "AxiomCheck.lean"],
                cwd=str(tmp_path),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=rem,
                check=False,
            )
            stdout_txt = r3.stdout or ""
            combined = (stdout_txt + "\n" + (r3.stderr or "")).strip()
            if r3.returncode != 0:
                return LeanVerifyResult(
                    passed=False,
                    failure_code="LEAN_SPEC_MISMATCH",
                    spec_sha256=actual_sha,
                    axioms_used=[],
                    runtime_ms=(time.monotonic() - t0) * 1000.0,
                    diagnostics=f"AxiomCheck.lean type/signature mismatch: {combined[:1200]}",
                )
        except subprocess.TimeoutExpired:
            return LeanVerifyResult(
                passed=False,
                failure_code="TIMEOUT",
                spec_sha256=actual_sha,
                axioms_used=[],
                runtime_ms=(time.monotonic() - t0) * 1000.0,
                diagnostics=f"Lean compilation exceeded timeout ({timeout_s}s)",
            )

    matches = list(_AXIOMS_ANY_RE.finditer(stdout_txt))
    if not matches:
        return LeanVerifyResult(
            passed=False,
            failure_code="LEAN_AXIOM_VIOLATION",
            spec_sha256=actual_sha,
            axioms_used=[],
            runtime_ms=(time.monotonic() - t0) * 1000.0,
            diagnostics=f"Missing #print axioms output: {combined[:1000]}",
        )
    last_ax = matches[-1]
    if last_ax.group("none") is not None:
        axioms_used: list[str] = []
    else:
        axioms_used = [a.strip() for a in last_ax.group("list").split(",") if a.strip()]

    disallowed = [a for a in axioms_used if a not in ALLOWED_AXIOMS]
    if disallowed:
        return LeanVerifyResult(
            passed=False,
            failure_code="LEAN_AXIOM_VIOLATION",
            spec_sha256=actual_sha,
            axioms_used=axioms_used,
            runtime_ms=(time.monotonic() - t0) * 1000.0,
            diagnostics=f"Disallowed axioms used: {disallowed}",
        )

    return LeanVerifyResult(
        passed=True,
        failure_code="NONE",
        spec_sha256=actual_sha,
        axioms_used=axioms_used,
        runtime_ms=(time.monotonic() - t0) * 1000.0,
        diagnostics=f"Lean 4 proof verified (axioms={axioms_used})",
    )
