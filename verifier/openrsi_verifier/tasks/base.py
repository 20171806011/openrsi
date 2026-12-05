"""Base task evaluator contract and sanitization helpers."""

from __future__ import annotations

import hashlib
import json
import math
import re
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any

from openrsi_verifier.models import (
    MAX_COUNTEREXAMPLE_BYTES,
    MAX_COUNTEREXAMPLE_KEYS,
    MAX_DIAGNOSTICS_CHARS,
    FailureCode,
    SubmissionEnvelope,
    TaskContext,
    TaskSpec,
    VerificationResult,
)

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HTML_TAG_RE = re.compile(r"""<[A-Za-z/!?](?:[^<>'"]|"[^"]*"|'[^']*')*>""")
_UNCLOSED_TAG_RE = re.compile(r"""<[A-Za-z/!?](?:[^<>'"]|"[^"]*"|'[^']*')*(?=<|\Z)""")
_UNCLOSED_QUOTE_TAG_RE = re.compile(r"<[A-Za-z/!?][^>]*(?:>|\Z)")
_TRIPLE_ANGLE_RE = re.compile(r"<{3,}")
_UNTRUSTED_DELIM_RE = re.compile(
    r"<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^>\n<]*)?>>>|<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^\s\"'<>]*)?",
    re.IGNORECASE,
)
_ANGLE_BRACKET_RE = re.compile(r"[<>]")
_UNTRUSTED_FALLBACK_RE = re.compile(
    r"(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^\s\"'<>]*)?(?:\s*>>>)?",
    re.IGNORECASE,
)
_EVENT_HANDLER_RE = re.compile(r"(?i)\bon\w+\s*=")
_JS_SCHEME_RE = re.compile(r"(?i)(?:javascript|vbscript)\s*:")
_DATA_HTML_RE = re.compile(r"(?i)data\s*:\s*(?:text/html|text/javascript|application/xhtml\+xml)")
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"']+")
_POSIX_PATH_RE = re.compile(r"/(?:Users|home|tmp|var|etc|opt)/[^\s\"']+")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def compute_spec_sha256(spec_payload: dict[str, Any]) -> str:
    canonical = json.dumps(spec_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sanitize_diagnostics(text: str, max_len: int = MAX_DIAGNOSTICS_CHARS) -> str:
    cleaned = _CTRL_RE.sub("", text or "")
    for _ in range(64):
        updated = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", cleaned)
        updated = _HTML_TAG_RE.sub("", updated)
        updated = _UNCLOSED_TAG_RE.sub("", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
        cleaned = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", cleaned)
    for _ in range(64):
        updated = _UNCLOSED_QUOTE_TAG_RE.sub("", cleaned)
        updated = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
        cleaned = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", cleaned)
    for _ in range(64):
        updated = _TRIPLE_ANGLE_RE.sub("", cleaned)
        updated = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _UNTRUSTED_FALLBACK_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _HTML_TAG_RE.sub("", updated)
        updated = _UNCLOSED_TAG_RE.sub("", updated)
        updated = _UNCLOSED_QUOTE_TAG_RE.sub("", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
        cleaned = _UNTRUSTED_FALLBACK_RE.sub("[DELIM_STRIPPED]", cleaned)
    cleaned = _EVENT_HANDLER_RE.sub("blocked-handler=", cleaned)
    cleaned = _JS_SCHEME_RE.sub("blocked-scheme:", cleaned)
    cleaned = _DATA_HTML_RE.sub("blocked-data-html", cleaned)
    cleaned = _WIN_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _POSIX_PATH_RE.sub("[HOST_PATH]", cleaned)
    return cleaned.strip()[:max_len]


def _sanitize_value(val: Any) -> Any:
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else 0.0
    if isinstance(val, str):
        return sanitize_diagnostics(val, max_len=256)
    if isinstance(val, list):
        return [_sanitize_value(v) for v in val[:16]]
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(val.items()):
            if idx >= MAX_COUNTEREXAMPLE_KEYS:
                break
            out[sanitize_diagnostics(str(k), max_len=64)] = _sanitize_value(v)
        return out
    return sanitize_diagnostics(str(val), max_len=128)


def sanitize_counterexample(obj: dict[str, Any] | None) -> dict[str, Any] | None:
    if obj is None:
        return None
    cleaned = _sanitize_value(obj)
    if not isinstance(cleaned, dict):
        return None
    while len(cleaned) > 0:
        encoded = json.dumps(cleaned, allow_nan=False, ensure_ascii=False).encode("utf-8")
        if len(encoded) <= MAX_COUNTEREXAMPLE_BYTES:
            return cleaned
        last_key = next(reversed(cleaned))
        cleaned.pop(last_key)
    return {}


class TaskEvaluator(ABC):
    """Abstract base class for every OpenRSI Day-1 task evaluator."""

    spec: TaskSpec

    def make_result(
        self,
        envelope: SubmissionEnvelope,
        ctx: TaskContext,
        *,
        passed: bool,
        failure_code: FailureCode,
        primary_score: float,
        metrics: dict[str, float | int | bool],
        budget_report: dict[str, int | float],
        diagnostics: str,
        counterexample: dict[str, Any] | None = None,
        spec_sha256: str | None = None,
    ) -> VerificationResult:
        nonfinite_fallback = 1e30 if self.spec.metrics.direction == "min" else 0.0
        score = float(primary_score)
        if not math.isfinite(score):
            score = nonfinite_fallback
        clean_metrics: dict[str, float | int | bool] = {}
        for k, v in metrics.items():
            if isinstance(v, bool):
                clean_metrics[k] = v
            elif isinstance(v, int):
                clean_metrics[k] = v
            else:
                fv = float(v)
                clean_metrics[k] = fv if math.isfinite(fv) else nonfinite_fallback
        clean_budget: dict[str, int | float] = {}
        for k, v in budget_report.items():
            if isinstance(v, bool):
                continue
            if isinstance(v, int):
                clean_budget[k] = v
            else:
                fv = float(v)
                clean_budget[k] = fv if math.isfinite(fv) else 0.0
        return VerificationResult(
            schema_version="openrsi.verdict.v1",
            submission_id=envelope.submission_id,
            task_id=self.spec.task_id,
            track=self.spec.track,
            code_sha256=envelope.code_sha256,
            spec_sha256=spec_sha256 or self.spec.spec_sha256,
            passed=passed,
            failure_code=failure_code,
            primary_score=score,
            metrics=clean_metrics,
            budget_report=clean_budget,
            sandbox_tier=ctx.sandbox_tier,
            seed_commitment=ctx.seed_commitment,
            sanitized_diagnostics=sanitize_diagnostics(diagnostics),
            counterexample_sanitized=sanitize_counterexample(counterexample),
            verified_at=utc_now(),
        )

    @abstractmethod
    def evaluate(self, envelope: SubmissionEnvelope, ctx: TaskContext) -> VerificationResult:
        """Execute deterministic + anti-cheat evaluation and return a VerificationResult."""
