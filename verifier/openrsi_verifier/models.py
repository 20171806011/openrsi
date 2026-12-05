"""Canonical Pydantic v2 models for OpenRSI verifier and schemas."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator, model_validator

SandboxTier = Literal["docker", "linux_unshare_seccomp", "subprocess_watchdog"]
TrackType = Literal["track_b_python", "track_a_exact", "track_a_lean"]
SourceChannel = Literal["github_issue", "github_pr", "live_api", "local_cli"]
ClaimMode = Literal["exclusive_lease", "arena"]
TaskStatus = Literal["open", "leased", "arena", "solved", "proposed"]
MetricDirection = Literal["min", "max"]
BottleneckId = Literal["B1", "B2", "B3", "B4", "B5", "B6"]

FailureCode = Literal[
    "NONE",
    "SYNTAX_OR_AST_BAN",
    "IMPORT_OR_AUDIT_VIOLATION",
    "TIMEOUT",
    "OOM",
    "BUDGET_EXCEEDED",
    "ACCURACY_BELOW_THRESHOLD",
    "EXACT_MISMATCH",
    "ANTI_CHEAT_FAIL",
    "LEAN_SPEC_MISMATCH",
    "LEAN_LEXICAL_BAN",
    "LEAN_AXIOM_VIOLATION",
    "SCHEMA_INVALID",
    "INTERNAL_ERROR",
]

MAX_CODE_BYTES = 262_144
MAX_DIAGNOSTICS_CHARS = 2000
MAX_COUNTEREXAMPLE_BYTES = 4096
MAX_COUNTEREXAMPLE_KEYS = 32


def _check_finite_recursive(obj: Any) -> Any:
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("Non-finite float is forbidden")
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, dict):
        return {str(k): _check_finite_recursive(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_check_finite_recursive(v) for v in obj]
    return obj


class SubmissionEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["openrsi.submission.v1"] = "openrsi.submission.v1"
    submission_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    task_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9-]+$")
    track: TrackType
    contributor_id: int = Field(ge=0)
    contributor_login: str = Field(min_length=1, max_length=64)
    source_channel: SourceChannel
    issue_number: int | None = Field(default=None, ge=1)
    parent_artifact_addr: str | None = Field(
        default=None, pattern=r"^\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]$"
    )
    code: str = Field(min_length=1, max_length=262_144)
    code_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    submitted_at: datetime

    @field_validator("contributor_id", mode="before")
    @classmethod
    def _reject_bool_contributor(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("contributor_id must be an integer, not bool")
        return v

    @field_validator("code")
    @classmethod
    def _validate_code_bytes(cls, v: str) -> str:
        encoded = v.encode("utf-8")
        if not encoded or len(encoded) > MAX_CODE_BYTES:
            raise ValueError(f"code UTF-8 length must be 1..{MAX_CODE_BYTES} bytes")
        return v

    @model_validator(mode="after")
    def _validate_envelope_invariants(self) -> "SubmissionEnvelope":
        expected_sha = hashlib.sha256(self.code.encode("utf-8")).hexdigest()
        if self.code_sha256 != expected_sha:
            raise ValueError(
                f"code_sha256 mismatch: expected {expected_sha}, got {self.code_sha256}"
            )
        if self.contributor_id == 0 and self.source_channel != "local_cli":
            raise ValueError("contributor_id=0 is allowed only when source_channel=='local_cli'")
        return self

    @classmethod
    def from_code(
        cls,
        *,
        submission_id: str,
        task_id: str,
        track: TrackType,
        code: str,
        contributor_id: int = 0,
        contributor_login: str = "local-dev",
        source_channel: SourceChannel = "local_cli",
        issue_number: int | None = None,
        parent_artifact_addr: str | None = None,
        submitted_at: datetime | None = None,
    ) -> "SubmissionEnvelope":
        ts = submitted_at or datetime.now(timezone.utc)
        sha = hashlib.sha256(code.encode("utf-8")).hexdigest()
        return cls(
            schema_version="openrsi.submission.v1",
            submission_id=submission_id,
            task_id=task_id,
            track=track,
            contributor_id=contributor_id,
            contributor_login=contributor_login,
            source_channel=source_channel,
            issue_number=issue_number,
            parent_artifact_addr=parent_artifact_addr,
            code=code,
            code_sha256=sha,
            submitted_at=ts,
        )


class VerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    schema_version: Literal["openrsi.verdict.v1"] = "openrsi.verdict.v1"
    submission_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    task_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9-]+$")
    track: TrackType
    code_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    spec_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    passed: bool
    failure_code: FailureCode
    primary_score: float
    metrics: dict[str, float | int | bool]
    budget_report: dict[str, int | float]
    sandbox_tier: SandboxTier
    seed_commitment: str = Field(pattern=r"^[0-9a-f]{64}$")
    sanitized_diagnostics: str = Field(max_length=MAX_DIAGNOSTICS_CHARS)
    counterexample_sanitized: dict[str, Any] | None = None
    verified_at: datetime

    @field_validator("primary_score", mode="before")
    @classmethod
    def _validate_primary_score(cls, v: Any) -> float:
        if isinstance(v, bool):
            raise ValueError("primary_score cannot be bool")
        val = float(v)
        if not math.isfinite(val):
            raise ValueError("primary_score must be finite")
        return val

    @field_validator("metrics")
    @classmethod
    def _validate_metrics(cls, v: dict[str, float | int | bool]) -> dict[str, float | int | bool]:
        for key, val in v.items():
            if isinstance(val, float) and not math.isfinite(val):
                raise ValueError(f"Metric '{key}' must be finite")
        return v

    @field_validator("budget_report", mode="before")
    @classmethod
    def _validate_budget_report(cls, v: Any) -> dict[str, int | float]:
        if not isinstance(v, dict):
            raise ValueError("budget_report must be a dict")
        cleaned: dict[str, int | float] = {}
        for key, val in v.items():
            if isinstance(val, bool):
                raise ValueError(f"budget_report['{key}'] cannot be bool")
            if isinstance(val, int):
                cleaned[str(key)] = val
            elif isinstance(val, float):
                if not math.isfinite(val):
                    raise ValueError(f"budget_report['{key}'] must be finite")
                cleaned[str(key)] = val
            else:
                raise ValueError(f"budget_report['{key}'] must be int or float")
        return cleaned

    @field_validator("counterexample_sanitized")
    @classmethod
    def _validate_counterexample(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is None:
            return None
        if len(v) > MAX_COUNTEREXAMPLE_KEYS:
            raise ValueError(f"counterexample_sanitized has > {MAX_COUNTEREXAMPLE_KEYS} keys")
        _check_finite_recursive(v)
        encoded = json.dumps(v, allow_nan=False, ensure_ascii=False).encode("utf-8")
        if len(encoded) > MAX_COUNTEREXAMPLE_BYTES:
            raise ValueError(
                f"counterexample_sanitized exceeds {MAX_COUNTEREXAMPLE_BYTES} bytes"
            )
        return v

    @model_validator(mode="after")
    def _validate_passed_failure_invariant(self) -> "VerificationResult":
        if self.passed and self.failure_code != "NONE":
            raise ValueError("passed=True requires failure_code=='NONE'")
        if not self.passed and self.failure_code == "NONE":
            raise ValueError("passed=False requires failure_code!='NONE'")
        return self


class TaskBudget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    time_limit_s: float = Field(gt=0)
    memory_mb: StrictInt = Field(ge=1)
    max_bytes: StrictInt | None = Field(default=None, ge=0)
    max_calls: StrictInt | None = Field(default=None, ge=1)
    max_steps: StrictInt | None = Field(default=None, ge=1)
    max_iters: StrictInt | None = Field(default=None, ge=1)
    max_rank: StrictInt | None = Field(default=None, ge=1)
    max_k: StrictInt | None = Field(default=None, ge=1)

    @field_validator("time_limit_s", mode="before")
    @classmethod
    def _reject_bool_time_limit(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("time_limit_s cannot be bool")
        return v


class TaskApiSignature(BaseModel):
    model_config = ConfigDict(extra="forbid")

    functions: list[str]
    entrypoint_module: str = Field(min_length=1)


class TaskMetricsSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    primary_metric: str = Field(min_length=1)
    direction: MetricDirection
    pass_threshold: float
    sota_value: float | None = None

    @field_validator("pass_threshold", "sota_value", mode="before")
    @classmethod
    def _reject_bool_metric_thresholds(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("metric threshold cannot be bool")
        return v


class TaskSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9-]+$")
    bottleneck_id: BottleneckId
    title: str = Field(min_length=1)
    title_zh: str = Field(min_length=1)
    description: str = Field(min_length=1)
    description_zh: str = Field(min_length=1)
    track: TrackType
    claim_mode: ClaimMode = "exclusive_lease"
    arena_fallback: bool = True
    status: TaskStatus = "open"
    active_lease_id: str | None = None
    active_claimant_login: str | None = None
    active_claimant_id: int | None = Field(default=None, ge=1)
    crowding_score: int = Field(default=0, ge=0)
    budget: TaskBudget
    api_signature: TaskApiSignature
    metrics: TaskMetricsSpec
    spec_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    companion_task_id: str | None = None
    parent_artifact_addr: str | None = None


class OracleTrace(BaseModel):
    model_config = ConfigDict(extra="forbid")

    oracle_name: str
    max_calls: int = Field(ge=1)
    calls_used: int = Field(default=0, ge=0)
    rejected_calls: int = Field(default=0, ge=0)
    exceeded: bool = False


@dataclass(frozen=True)
class TaskContext:
    sandbox_tier: SandboxTier
    public_seed: bytes
    anti_cheat_seed: bytes
    seed_commitment: str
    hmac_secret_used: bool
    timeout_scale: float = 1.0
