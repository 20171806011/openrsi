"""Tests for canonical Draft 2020-12 JSON schemas and Pydantic v2 models."""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from openrsi_verifier.models import SubmissionEnvelope, VerificationResult
from openrsi_verifier.tasks.registry import list_task_specs

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "schemas"


def _load_schema(name: str) -> dict:
    return json.loads((SCHEMAS_DIR / name).read_text(encoding="utf-8"))


def test_all_schemas_are_valid_draft_2020_12() -> None:
    for name in (
        "submission.v1.schema.json",
        "verdict.v1.schema.json",
        "config.schema.json",
        "ledger.schema.json",
    ):
        schema = _load_schema(name)
        jsonschema.Draft202012Validator.check_schema(schema)


def test_submission_envelope_pydantic_and_schema_parity() -> None:
    schema = _load_schema("submission.v1.schema.json")
    env = SubmissionEnvelope.from_code(
        submission_id="sub-001",
        task_id="b1-kv-quant-2bit",
        track="track_b_python",
        code="def compress_keys(k): return b''\n",
        contributor_id=0,
        contributor_login="local-dev",
        source_channel="local_cli",
    )
    payload = env.model_dump(mode="json")
    jsonschema.validate(instance=payload, schema=schema)


def test_submission_envelope_rejects_bad_sha_oversize_and_anon_remote() -> None:
    now = datetime.now(timezone.utc)
    with pytest.raises(ValidationError):
        SubmissionEnvelope(
            submission_id="sub-bad-sha",
            task_id="b1-kv-quant-2bit",
            track="track_b_python",
            contributor_id=0,
            contributor_login="local-dev",
            source_channel="local_cli",
            code="x = 1",
            code_sha256="0" * 64,
            submitted_at=now,
        )

    with pytest.raises(ValidationError):
        SubmissionEnvelope.from_code(
            submission_id="sub-oversize",
            task_id="b1-kv-quant-2bit",
            track="track_b_python",
            code="a" * 262_145,
        )

    with pytest.raises(ValidationError):
        SubmissionEnvelope.from_code(
            submission_id="sub-anon-issue",
            task_id="b1-kv-quant-2bit",
            track="track_b_python",
            code="x = 1",
            contributor_id=0,
            source_channel="github_issue",
        )


def test_verdict_pydantic_and_schema_parity() -> None:
    schema = _load_schema("verdict.v1.schema.json")
    now = datetime.now(timezone.utc)
    verdict = VerificationResult(
        submission_id="sub-001",
        task_id="b1-kv-quant-2bit",
        track="track_b_python",
        code_sha256="a" * 64,
        spec_sha256="b" * 64,
        passed=True,
        failure_code="NONE",
        primary_score=0.935,
        metrics={"pearson_r_public": 0.935, "zero_sorry": True},
        budget_report={"bytes": 32780, "runtime_ms": 120.5},
        sandbox_tier="subprocess_watchdog",
        seed_commitment="c" * 64,
        sanitized_diagnostics="ok",
        counterexample_sanitized=None,
        verified_at=now,
    )
    jsonschema.validate(instance=verdict.model_dump(mode="json"), schema=schema)

    with pytest.raises(ValidationError):
        VerificationResult(
            submission_id="sub-nan",
            task_id="b1-kv-quant-2bit",
            track="track_b_python",
            code_sha256="a" * 64,
            spec_sha256="b" * 64,
            passed=True,
            failure_code="NONE",
            primary_score=math.nan,
            metrics={},
            budget_report={"bytes": 10},
            sandbox_tier="subprocess_watchdog",
            seed_commitment="c" * 64,
            sanitized_diagnostics="ok",
            counterexample_sanitized=None,
            verified_at=now,
        )

    with pytest.raises(ValidationError):
        VerificationResult(
            submission_id="sub-bool-budget",
            task_id="b1-kv-quant-2bit",
            track="track_b_python",
            code_sha256="a" * 64,
            spec_sha256="b" * 64,
            passed=True,
            failure_code="NONE",
            primary_score=0.9,
            metrics={},
            budget_report={"bytes": True},  # type: ignore[dict-item]
            sandbox_tier="subprocess_watchdog",
            seed_commitment="c" * 64,
            sanitized_diagnostics="ok",
            counterexample_sanitized=None,
            verified_at=now,
        )

    with pytest.raises(ValidationError):
        VerificationResult(
            submission_id="sub-bad-flag",
            task_id="b1-kv-quant-2bit",
            track="track_b_python",
            code_sha256="a" * 64,
            spec_sha256="b" * 64,
            passed=True,
            failure_code="TIMEOUT",
            primary_score=0.0,
            metrics={},
            budget_report={"bytes": 10},
            sandbox_tier="subprocess_watchdog",
            seed_commitment="c" * 64,
            sanitized_diagnostics="bad",
            counterexample_sanitized=None,
            verified_at=now,
        )


def test_config_and_ledger_snapshot_schema_parity() -> None:
    cfg_schema = _load_schema("config.schema.json")
    cfg = {
        "schema_version": "openrsi.config.v1",
        "repo_owner": "20171806011",
        "repo_name": "openrsi",
        "pages_url": "https://20171806011.github.io/openrsi/",
        "live_api_url": "",
        "health_timeout_ms": 2500,
        "default_mode": "github_native",
        "cors_enabled": True,
    }
    jsonschema.validate(instance=cfg, schema=cfg_schema)

    ledger_schema = _load_schema("ledger.schema.json")
    now = "2026-12-03T16:00:00Z"
    task_dicts = [spec.model_dump(mode="json") for spec in list_task_specs()]
    assert len(task_dicts) == 10

    snapshot = {
        "status": {
            "schema_version": "openrsi.status.v1",
            "updated_at": now,
            "ledger_commit": "0" * 40,
            "platform_mode": "github_native",
            "counts": {
                "bottlenecks": 6,
                "tasks_total": 10,
                "tasks_open": 10,
                "active_leases": 0,
                "verified_artifacts": 10,
                "graveyard_entries": 0,
                "critiques": 0,
            },
            "verifier_versions": {
                "kernel": "openrsi.verifier.v1",
                "sandbox_image": "openrsi-sandbox:py312",
                "lean_toolchain": "leanprover/lean4:v4.36.0",
            },
        },
        "bottlenecks": {
            "schema_version": "openrsi.bottlenecks.v1",
            "updated_at": now,
            "bottlenecks": [
                {
                    "id": "B1",
                    "title": ">1M Context & Memory Wall",
                    "title_zh": ">1M 上下文与内存墙",
                    "description": "KV quantization, O(1) recall, sparse routing, and S^3 theory.",
                    "description_zh": "KV 量化、O(1) 召回、稀疏路由与 S^3 理论。",
                    "spearhead": True,
                    "target_metric": "bpc / recall / variance",
                    "sota_summary": "Baseline verified",
                    "task_ids": ["b1-kv-quant-2bit"],
                    "progress_pct": 100.0,
                }
            ],
        },
        "dag": {
            "schema_version": "openrsi.dag.v1",
            "updated_at": now,
            "nodes": [
                {
                    "id": "b1-theory-error-bound",
                    "task_id": "b1-theory-error-bound",
                    "bottleneck_id": "B1",
                    "label": "S^3 Error Bound",
                    "label_zh": "S^3 误差界",
                    "status": "solved",
                    "track": "track_a_exact",
                    "sota_score": 0.25,
                    "artifact_addr": "[[rsi:b1-theory-error-bound:0001]]",
                }
            ],
            "edges": [
                {
                    "source": "b1-theory-error-bound",
                    "target": "b1-theory-error-bound-lean",
                    "relation": "companion",
                }
            ],
        },
        "tasks": {
            "schema_version": "openrsi.tasks.v1",
            "updated_at": now,
            "tasks": task_dicts,
        },
        "leases": {
            "schema_version": "openrsi.leases.v1",
            "updated_at": now,
            "default_ttl_hours": 24,
            "max_renewals": 3,
            "leases": [],
        },
        "leaderboard": {
            "schema_version": "openrsi.leaderboard.v1",
            "updated_at": now,
            "entries": [
                {
                    "task_id": "b1-kv-quant-2bit",
                    "artifact_addr": "[[rsi:b1-kv-quant-2bit:0001]]",
                    "submission_id": "day1-b1-kv",
                    "contributor_id": 1,
                    "contributor_login": "openrsi-bot",
                    "track": "track_b_python",
                    "primary_score": 0.935,
                    "secondary_metrics": {"top5_recall": 0.9},
                    "resource_footprint": {"bytes": 32780, "runtime_ms": 120.0},
                    "is_sota": True,
                    "is_pareto": True,
                    "verified_at": now,
                }
            ],
            "pareto_frontiers": {"b1-kv-quant-2bit": ["[[rsi:b1-kv-quant-2bit:0001]]"]},
        },
        "artifacts": {
            "schema_version": "openrsi.artifacts.v1",
            "updated_at": now,
            "artifacts": [
                {
                    "artifact_addr": "[[rsi:b1-kv-quant-2bit:0001]]",
                    "task_id": "b1-kv-quant-2bit",
                    "submission_id": "day1-b1-kv",
                    "contributor_id": 1,
                    "contributor_login": "openrsi-bot",
                    "parent_addr": None,
                    "code_sha256": "a" * 64,
                    "spec_sha256": "b" * 64,
                    "verdict_sha256": "c" * 64,
                    "primary_score": 0.935,
                    "metrics": {"pearson_r": 0.935},
                    "registry_path": "registry/artifacts/b1-kv-quant-2bit/rsi-b1-kv-quant-2bit-0001.json",
                    "created_at": now,
                    "falsified": False,
                    "critique_ids": [],
                }
            ],
        },
        "graveyard": {
            "schema_version": "openrsi.graveyard.v1",
            "updated_at": now,
            "entries": [
                {
                    "graveyard_id": "gy-001",
                    "task_id": "b1-kv-quant-2bit",
                    "submission_id": "sub-fail-001",
                    "contributor_id": 0,
                    "contributor_login": "local-dev",
                    "failure_code": "ACCURACY_BELOW_THRESHOLD",
                    "summary_sanitized": "Pearson r=0.55 < 0.90",
                    "counterexample_sanitized": {"r": 0.55},
                    "created_at": now,
                }
            ],
        },
        "submissions_recent": {
            "schema_version": "openrsi.submissions_recent.v1",
            "updated_at": now,
            "submissions": [
                {
                    "submission_id": "day1-b1-kv",
                    "task_id": "b1-kv-quant-2bit",
                    "contributor_id": 1,
                    "contributor_login": "openrsi-bot",
                    "track": "track_b_python",
                    "source_channel": "local_cli",
                    "passed": True,
                    "failure_code": "NONE",
                    "primary_score": 0.935,
                    "artifact_addr": "[[rsi:b1-kv-quant-2bit:0001]]",
                    "sandbox_tier": "subprocess_watchdog",
                    "verified_at": now,
                }
            ],
        },
    }

    # Validate full snapshot AND every individual file against ledger.schema.json
    jsonschema.validate(instance=snapshot, schema=ledger_schema)
    for key, subdoc in snapshot.items():
        jsonschema.validate(instance=subdoc, schema=ledger_schema)
