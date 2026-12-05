"""4-Step Anti-Slop Readiness Gate validator for task decomposition proposals."""

from __future__ import annotations

import math
import re
import sqlite3
from typing import Any, Literal

from openrsi_verifier.models import BottleneckId, TaskApiSignature, TaskBudget, TaskMetricsSpec, TrackType
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from openrsi_backend.security import sanitize_untrusted_text

_TASK_ID_RE = re.compile(r"^[a-z0-9-]+$")
_ARTIFACT_ADDR_RE = re.compile(r"^\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]$")
_MODULE_OR_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_HAS_NUMBER_RE = re.compile(r"\d")
_PLACEHOLDER_RE = re.compile(
    r"\[(?:DELIM_STRIPPED|STRIPPED_MARKER|DELIM_PREFIX_STRIPPED|REDACTED_PATH|HOST_PATH)\]_?"
    r"|<(?:redacted-path|host-path|host_path)>",
    re.IGNORECASE,
)
_ACTIVE_INJECTION_RE = re.compile(
    r"<\s*/?\s*(?:script|iframe|svg|img|object|embed|style|link|meta|base|form)\b"
    r"|\bon\w+\s*="
    r"|(?:javascript|vbscript)\s*:"
    r"|data\s*:\s*(?:text/html|text/javascript|application/xhtml\+xml)",
    re.IGNORECASE,
)


def _strip_placeholders(text: str) -> str:
    return re.sub(r"\s+", " ", _PLACEHOLDER_RE.sub("", text)).strip()

_STEP1_SLOP_PHRASES = (
    "tbd",
    "todo",
    "lorem ipsum",
    "placeholder",
    "n/a",
    "smarter",
    "better overall",
    "more intelligent",
    "higher quality",
    "general improvement",
)
_STEP2_UNBOUNDED_PHRASES = (
    "unlimited",
    "unbounded",
    "infinite",
    "no limit",
    "without limit",
    "any memory",
    "any time",
)
_STEP3_SLOP_ORACLE_PHRASES = (
    "llm judge",
    "llm-as-a-judge",
    "gpt-4",
    "human review",
    "manual grading",
    "subjective",
    "vibes",
    "self-reported",
)
_STEP4_SLOP_PHRASES = (
    "tbd",
    "todo",
    "lorem ipsum",
    "placeholder",
    "n/a",
)


class DecompositionProposal(BaseModel):
    """Accepts both structured and 4-step natural-language Anti-Slop decomposition payloads."""

    model_config = ConfigDict(extra="ignore")

    bottleneck_id: BottleneckId | None = None
    parent_task_or_bottleneck: str = Field(default="B1", min_length=1, max_length=128)
    proposed_task_id: str = Field(min_length=3, max_length=64)
    title: str | None = Field(default=None, max_length=160)
    proposed_title: str | None = Field(default=None, max_length=160)
    title_zh: str | None = Field(default=None, max_length=160)
    proposed_title_zh: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=4000)
    description_zh: str | None = Field(default=None, max_length=4000)
    track: TrackType = "track_b_python"
    claim_mode: Literal["exclusive_lease", "exclusive", "arena"] = "exclusive_lease"
    arena_mode: bool | None = None
    arena_fallback: bool = True

    # Structured specs (optional; inferred safely from step1-step4 when omitted)
    api_signature: TaskApiSignature | None = None
    metrics: TaskMetricsSpec | None = None
    budget: TaskBudget | None = None

    # 4-Step Anti-Slop Evidence Fields (canonical REST & MCP interface)
    step1_exact_metric: str = Field(default="", max_length=2000)
    step2_bounded_budget: str = Field(default="", max_length=2000)
    step3_falsifiable_oracle: str = Field(default="", max_length=2000)
    step4_nontrivial_baseline: str = Field(default="", max_length=2000)

    # Alternate explicit fields
    failure_gap_evidence: str = Field(default="", max_length=2000)
    deterministic_oracle_spec: str = Field(default="", max_length=2000)
    anti_cheat_plan: str = Field(default="", max_length=2000)
    non_redundancy_rationale: str = Field(default="", max_length=2000)

    _had_active_injection: bool = PrivateAttr(default=False)

    @model_validator(mode="after")
    def _normalize_fields(self) -> "DecompositionProposal":
        if self.claim_mode == "exclusive":
            self.claim_mode = "exclusive_lease"
        if self.arena_mode is True and self.claim_mode == "exclusive_lease":
            self.claim_mode = "arena"

        text_fields = (
            ("title", 160),
            ("proposed_title", 160),
            ("title_zh", 160),
            ("proposed_title_zh", 160),
            ("description", 4000),
            ("description_zh", 4000),
            ("step1_exact_metric", 2000),
            ("step2_bounded_budget", 2000),
            ("step3_falsifiable_oracle", 2000),
            ("step4_nontrivial_baseline", 2000),
            ("failure_gap_evidence", 2000),
            ("deterministic_oracle_spec", 2000),
            ("anti_cheat_plan", 2000),
            ("non_redundancy_rationale", 2000),
        )
        for fname, max_len in text_fields:
            raw_val = getattr(self, fname)
            if raw_val is not None:
                if _ACTIVE_INJECTION_RE.search(raw_val):
                    self._had_active_injection = True
                cleaned_val = sanitize_untrusted_text(raw_val, max_len=max_len).strip()
                if _ACTIVE_INJECTION_RE.search(cleaned_val):
                    self._had_active_injection = True
                setattr(self, fname, cleaned_val)

        if self.metrics is not None:
            raw_pm = self.metrics.primary_metric
            if _ACTIVE_INJECTION_RE.search(raw_pm):
                self._had_active_injection = True
            cleaned_pm = sanitize_untrusted_text(raw_pm, max_len=160).strip()
            if (
                _ACTIVE_INJECTION_RE.search(cleaned_pm)
                or _PLACEHOLDER_RE.search(cleaned_pm)
                or cleaned_pm != raw_pm.strip()
            ):
                self._had_active_injection = True
            self.metrics.primary_metric = cleaned_pm

        if self.api_signature is not None:
            raw_mod = self.api_signature.entrypoint_module
            if _ACTIVE_INJECTION_RE.search(raw_mod):
                self._had_active_injection = True
            cleaned_mod = sanitize_untrusted_text(raw_mod, max_len=128).strip()
            if (
                _ACTIVE_INJECTION_RE.search(cleaned_mod)
                or _PLACEHOLDER_RE.search(cleaned_mod)
                or cleaned_mod != raw_mod.strip()
            ):
                self._had_active_injection = True
            self.api_signature.entrypoint_module = cleaned_mod

            cleaned_fns: list[str] = []
            for raw_fn in self.api_signature.functions:
                if _ACTIVE_INJECTION_RE.search(raw_fn):
                    self._had_active_injection = True
                cleaned_fn = sanitize_untrusted_text(raw_fn, max_len=128).strip()
                if (
                    _ACTIVE_INJECTION_RE.search(cleaned_fn)
                    or _PLACEHOLDER_RE.search(cleaned_fn)
                    or cleaned_fn != raw_fn.strip()
                ):
                    self._had_active_injection = True
                cleaned_fns.append(cleaned_fn)
            self.api_signature.functions = cleaned_fns

        if not self.title and self.proposed_title:
            self.title = self.proposed_title
        if not self.title_zh and self.proposed_title_zh:
            self.title_zh = self.proposed_title_zh
        return self

    def effective_title(self) -> str:
        return (self.title or self.proposed_title or "").strip()

    def effective_title_zh(self) -> str:
        return (self.title_zh or self.proposed_title_zh or self.effective_title()).strip()

    def effective_description(self) -> str:
        if self.description and self.description.strip():
            return self.description.strip()
        parts = [
            self.step1_exact_metric.strip(),
            self.step2_bounded_budget.strip(),
            self.step3_falsifiable_oracle.strip(),
            self.step4_nontrivial_baseline.strip(),
        ]
        joined = " | ".join(p for p in parts if p)
        return joined or self.effective_title() or self.proposed_task_id

    def effective_description_zh(self) -> str:
        if self.description_zh and self.description_zh.strip():
            return self.description_zh.strip()
        return self.effective_description()


class GateStepResult(BaseModel):
    step: int
    name: str
    passed: bool
    reasons: list[str]


class GateValidationResult(BaseModel):
    passed: bool
    ready: bool
    readiness_score: float
    steps: list[GateStepResult]
    errors: list[str]
    warnings: list[str]


def _jaccard_similarity(text_a: str, text_b: str) -> float:
    toks_a = set(_TOKEN_RE.findall(text_a.lower()))
    toks_b = set(_TOKEN_RE.findall(text_b.lower()))
    if not toks_a or not toks_b:
        return 0.0
    return len(toks_a & toks_b) / len(toks_a | toks_b)


def resolve_bottleneck_id(
    conn: sqlite3.Connection,
    proposal: DecompositionProposal,
) -> tuple[str | None, bool]:
    """Resolve bottleneck_id (B1..B6) and whether parent_task_or_bottleneck exists."""
    parent = proposal.parent_task_or_bottleneck.strip()
    upper = parent.upper()
    if proposal.bottleneck_id is not None:
        if upper in {"B1", "B2", "B3", "B4", "B5", "B6"}:
            return proposal.bottleneck_id, upper == proposal.bottleneck_id
        trow = conn.execute(
            "SELECT bottleneck_id FROM tasks WHERE task_id = ?", (parent,)
        ).fetchone()
        if trow is not None:
            return proposal.bottleneck_id, True
        if _ARTIFACT_ADDR_RE.fullmatch(parent):
            arow = conn.execute(
                "SELECT 1 FROM artifacts WHERE artifact_addr = ?", (parent,)
            ).fetchone()
            return proposal.bottleneck_id, arow is not None
        return proposal.bottleneck_id, False

    if upper in {"B1", "B2", "B3", "B4", "B5", "B6"}:
        return upper, True
    trow = conn.execute(
        "SELECT bottleneck_id FROM tasks WHERE task_id = ?", (parent,)
    ).fetchone()
    if trow is not None:
        return str(trow["bottleneck_id"]), True
    if _ARTIFACT_ADDR_RE.fullmatch(parent):
        arow = conn.execute(
            """
            SELECT t.bottleneck_id
            FROM artifacts a
            JOIN tasks t ON a.task_id = t.task_id
            WHERE a.artifact_addr = ?
            """,
            (parent,),
        ).fetchone()
        if arow is not None:
            return str(arow["bottleneck_id"]), True
    return None, False


def validate_decomposition(
    conn: sqlite3.Connection,
    proposal: DecompositionProposal,
) -> GateValidationResult:
    """Execute the deterministic 4-Step Anti-Slop Readiness Gate against current DB state."""
    warnings: list[str] = []
    resolved_bn, parent_valid = resolve_bottleneck_id(conn, proposal)

    # --- Step 1: Exact Metric & Grounding ---
    s1_reasons: list[str] = []
    if proposal._had_active_injection:
        s1_reasons.append(
            "Decomposition fields must not contain HTML tags, script handlers, or forged UNTRUSTED_DATA delimiters"
        )
    tid = proposal.proposed_task_id.strip()
    if not _TASK_ID_RE.fullmatch(tid):
        s1_reasons.append("proposed_task_id must match ^[a-z0-9-]+$")
    if not parent_valid or resolved_bn is None:
        s1_reasons.append(
            "parent_task_or_bottleneck must reference B1..B6, an existing task_id, or a verified [[rsi:...]] artifact"
        )
    clean_title = _strip_placeholders(proposal.effective_title())
    if len(clean_title) < 4:
        s1_reasons.append("proposed_title / title must be at least 4 non-placeholder characters")

    step1_raw = sanitize_untrusted_text(
        proposal.step1_exact_metric or proposal.failure_gap_evidence, max_len=2000
    ).strip()
    step1_text = _strip_placeholders(step1_raw)
    if len(step1_text) < 12:
        s1_reasons.append("Step 1 exact metric / failure gap evidence is missing or too short (>= 12 chars)")
    else:
        lower_s1 = step1_text.lower()
        for bad in _STEP1_SLOP_PHRASES:
            if bad in lower_s1:
                s1_reasons.append(f"Step 1 contains vague/placeholder phrase {bad!r}")
        if proposal.metrics is None:
            if not _HAS_NUMBER_RE.search(step1_text):
                s1_reasons.append("Step 1 exact metric must include a quantitative numeric threshold")
        else:
            raw_pm_val = proposal.metrics.primary_metric
            if "\n" in raw_pm_val or "\r" in raw_pm_val:
                s1_reasons.append("metrics.primary_metric must be a single-line string")
            pm_clean = _strip_placeholders(raw_pm_val)
            if not pm_clean:
                s1_reasons.append("metrics.primary_metric must not be empty")
            if not math.isfinite(proposal.metrics.pass_threshold):
                s1_reasons.append("metrics.pass_threshold must be finite")
            if proposal.metrics.sota_value is not None and not math.isfinite(proposal.metrics.sota_value):
                s1_reasons.append("metrics.sota_value must be finite")

    # --- Step 2: Bounded Budget ---
    s2_reasons: list[str] = []
    step2_raw = sanitize_untrusted_text(proposal.step2_bounded_budget, max_len=2000).strip()
    step2_text = _strip_placeholders(step2_raw)
    if proposal.budget is not None:
        if (
            not math.isfinite(proposal.budget.time_limit_s)
            or proposal.budget.time_limit_s <= 0
            or proposal.budget.time_limit_s > 300
        ):
            s2_reasons.append("budget.time_limit_s must be finite and in (0, 300]")
        if proposal.budget.memory_mb < 16 or proposal.budget.memory_mb > 2048:
            s2_reasons.append("budget.memory_mb must be in [16, 2048]")
        has_cap = any(
            getattr(proposal.budget, f) is not None
            for f in ("max_bytes", "max_calls", "max_steps", "max_iters", "max_rank", "max_k")
        )
        if not has_cap and proposal.track != "track_a_lean":
            s2_reasons.append("Structured budget must specify at least one algorithmic cap (max_bytes/calls/steps/iters/rank/k)")
    if step2_text:
        if len(step2_text) < 10:
            s2_reasons.append("Step 2 bounded budget must be at least 10 characters")
        lower_s2 = step2_text.lower()
        for bad in _STEP2_UNBOUNDED_PHRASES:
            if bad in lower_s2:
                s2_reasons.append(f"Step 2 budget contains unbounded phrasing {bad!r}")
        if not _HAS_NUMBER_RE.search(step2_text):
            s2_reasons.append("Step 2 bounded budget must include explicit numeric resource limits")
    elif proposal.budget is None:
        s2_reasons.append("Step 2 bounded budget specification is required")

    # --- Step 3: Falsifiable Deterministic Oracle ---
    s3_reasons: list[str] = []
    step3_raw = sanitize_untrusted_text(
        proposal.step3_falsifiable_oracle or proposal.deterministic_oracle_spec or proposal.anti_cheat_plan,
        max_len=2000,
    ).strip()
    step3_text = _strip_placeholders(step3_raw)
    if len(step3_text) < 15:
        s3_reasons.append("Step 3 falsifiable oracle specification is missing or too short (>= 15 chars)")
    else:
        lower_s3 = step3_text.lower()
        for bad in _STEP3_SLOP_ORACLE_PHRASES:
            if bad in lower_s3:
                s3_reasons.append(f"Step 3 relies on non-deterministic/slop oracle {bad!r}")
    if proposal.api_signature is not None:
        mod = proposal.api_signature.entrypoint_module.strip()
        if not mod:
            s3_reasons.append("api_signature.entrypoint_module cannot be empty")
        elif proposal.track == "track_b_python":
            mod_parts = mod.split(".")
            if not all(
                part.isascii() and part.isidentifier() and not part.startswith("_")
                for part in mod_parts
            ):
                s3_reasons.append(
                    f"Python entrypoint_module {mod!r} must be a public module identifier"
                )
        elif not _MODULE_OR_IDENT_RE.fullmatch(mod):
            s3_reasons.append(
                f"api_signature.entrypoint_module {mod!r} must match safe module/file identifier pattern"
            )

        if not proposal.api_signature.functions:
            s3_reasons.append("api_signature.functions cannot be empty")
        else:
            for fn in proposal.api_signature.functions:
                if proposal.track == "track_b_python":
                    if not fn.isascii() or not fn.isidentifier() or fn.startswith("_"):
                        s3_reasons.append(f"Python entrypoint {fn!r} must be a public identifier")
                elif not _MODULE_OR_IDENT_RE.fullmatch(fn):
                    s3_reasons.append(
                        f"api_signature function {fn!r} must match safe identifier pattern"
                    )

    # --- Step 4: Non-Triviality Baseline & Non-Redundancy ---
    s4_reasons: list[str] = []
    step4_raw = sanitize_untrusted_text(
        proposal.step4_nontrivial_baseline or proposal.non_redundancy_rationale,
        max_len=2000,
    ).strip()
    step4_text = _strip_placeholders(step4_raw)
    if len(step4_text) < 15:
        s4_reasons.append("Step 4 non-triviality baseline / non-redundancy rationale is missing or too short (>= 15 chars)")
    else:
        lower_s4 = step4_text.lower()
        for bad in _STEP4_SLOP_PHRASES:
            if bad in lower_s4:
                s4_reasons.append(f"Step 4 contains placeholder phrase {bad!r}")

    existing_rows = conn.execute(
        "SELECT task_id, bottleneck_id, title, description FROM tasks"
    ).fetchall()
    prop_title = proposal.effective_title()
    prop_desc = proposal.effective_description()
    for row in existing_rows:
        if row["task_id"] == tid:
            s4_reasons.append(f"Task ID {tid!r} already exists")
            break
        if row["title"].strip().lower() == prop_title.lower() and prop_title:
            s4_reasons.append(f"Task title collides with existing task {row['task_id']!r}")
            break
        if resolved_bn and row["bottleneck_id"] == resolved_bn:
            sim = _jaccard_similarity(
                f"{prop_title} {prop_desc}",
                f"{row['title']} {row['description']}",
            )
            if sim >= 0.85:
                s4_reasons.append(
                    f"Proposed task is redundant with existing task {row['task_id']!r} (similarity={sim:.2f})"
                )
                break

    steps = [
        GateStepResult(step=1, name="exact_metric_and_grounding", passed=len(s1_reasons) == 0, reasons=s1_reasons),
        GateStepResult(step=2, name="bounded_budget", passed=len(s2_reasons) == 0, reasons=s2_reasons),
        GateStepResult(step=3, name="falsifiable_oracle", passed=len(s3_reasons) == 0, reasons=s3_reasons),
        GateStepResult(step=4, name="nontrivial_baseline_and_non_redundancy", passed=len(s4_reasons) == 0, reasons=s4_reasons),
    ]
    passed_count = sum(1 for s in steps if s.passed)
    all_passed = passed_count == 4
    errors = [reason for s in steps for reason in s.reasons]
    return GateValidationResult(
        passed=all_passed,
        ready=all_passed,
        readiness_score=passed_count / 4.0,
        steps=steps,
        errors=errors,
        warnings=warnings,
    )


def build_defaults_for_new_task(proposal: DecompositionProposal) -> dict[str, Any]:
    """Derive concrete TaskBudget / TaskApiSignature / TaskMetricsSpec when proposal uses 4-step strings."""
    budget = proposal.budget or TaskBudget(time_limit_s=30.0, memory_mb=512, max_calls=100)
    api_sig = proposal.api_signature or TaskApiSignature(
        functions=["solve"] if proposal.track != "track_a_lean" else ["main_theorem"],
        entrypoint_module="submission" if proposal.track == "track_b_python" else "certificate.json",
    )
    metrics = proposal.metrics or TaskMetricsSpec(
        primary_metric="score",
        direction="max",
        pass_threshold=0.9,
        sota_value=None,
    )
    return {
        "budget": budget.model_dump(),
        "api_signature": api_sig.model_dump(),
        "metrics": metrics.model_dump(),
    }
