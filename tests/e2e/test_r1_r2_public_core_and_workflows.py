"""R1 & R2 E2E tests for Features #15-#18: Public Core Ledger, Issue Forms, Hardened Workflows & Static Audit."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml

from conftest import REPO_ROOT, require_path

pytestmark = [pytest.mark.r1, pytest.mark.r2]


def _copy_public_core(dst: Path) -> None:
    for folder in ("data", "registry", "schemas", "scripts", ".github"):
        src = REPO_ROOT / folder
        if src.exists():
            shutil.copytree(src, dst / folder)
    for fname in ("config.json", "join.txt"):
        f = REPO_ROOT / fname
        if f.exists():
            shutil.copy2(f, dst / fname)


def _find_ci_script(base: Path, name_hint: str) -> Path:
    candidates = [
        base / "scripts" / "ci" / f"{name_hint}.py",
        base / "scripts" / f"{name_hint}.py",
        base / ".github" / "scripts" / f"{name_hint}.py",
    ]
    for c in candidates:
        if c.exists():
            return c
    matches = list(base.rglob(f"*{name_hint}*.py"))
    assert matches, f"Could not find CI script matching {name_hint} under {base}"
    return matches[0]


# ===========================================================================
# Feature #15: Public Repo Core & Day-1 Seeded Ledger
# ===========================================================================


@pytest.mark.tier1
def test_T1_P01_all_9_data_json_valid(require_public_core: Path, validate_json_schema) -> None:
    files = [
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
    for fname in files:
        p = require_public_core / "data" / fname
        assert p.is_file(), f"Missing {p}"
        doc = json.loads(p.read_text(encoding="utf-8"))
        assert "schema_version" in doc and "updated_at" in doc
        snapshot[fname.removesuffix(".json")] = doc
    validate_json_schema(snapshot, "ledger.schema.json")


@pytest.mark.tier1
def test_T1_P02_tasks_verifier_1to1_parity(require_public_core: Path, require_verifier) -> None:
    from openrsi_verifier.tasks import registry

    tasks_doc = json.loads((require_public_core / "data" / "tasks.json").read_text(encoding="utf-8"))
    disk_tasks = {t["task_id"]: t for t in tasks_doc["tasks"]}
    reg_map = {s.task_id: s for s in registry.list_task_specs()}
    assert set(disk_tasks.keys()) == set(reg_map.keys())
    assert len(disk_tasks) >= 10


@pytest.mark.tier1
def test_T1_P03_bottlenecks_and_dag_integrity(require_public_core: Path) -> None:
    bn = json.loads((require_public_core / "data" / "bottlenecks.json").read_text(encoding="utf-8"))
    dag = json.loads((require_public_core / "data" / "dag.json").read_text(encoding="utf-8"))
    b_list = bn.get("bottlenecks", bn)
    b_ids = {b["id"] for b in b_list}
    assert b_ids == {"B1", "B2", "B3", "B4", "B5", "B6"}
    b1 = next(b for b in b_list if b["id"] == "B1")
    assert b1.get("spearhead") is True
    node_ids = {n["id"] for n in dag["nodes"]}
    for e in dag["edges"]:
        assert e["source"] in node_ids and e["target"] in node_ids
    assert any(
        {e["source"], e["target"]} == {"b1-theory-error-bound", "b1-theory-error-bound-lean"}
        and e.get("relation", e.get("edge_type")) == "companion"
        for e in dag["edges"]
    )


@pytest.mark.tier1
def test_T1_P04_day1_artifacts_and_registry_files(require_public_core: Path) -> None:
    arts = json.loads((require_public_core / "data" / "artifacts.json").read_text(encoding="utf-8"))["artifacts"]
    lb = json.loads((require_public_core / "data" / "leaderboard.json").read_text(encoding="utf-8"))["entries"]
    status = json.loads((require_public_core / "data" / "status.json").read_text(encoding="utf-8"))
    assert len(arts) >= 9
    assert len(lb) >= 9
    for art in arts:
        assert re.fullmatch(r"\[\[rsi:[a-z0-9-]+:\d{4}\]\]", art["artifact_addr"])
        reg_p = require_public_core / art["registry_path"]
        assert reg_p.exists(), f"Missing registry artifact file {reg_p}"
    assert status["counts"]["verified_artifacts"] == len(arts)


@pytest.mark.tier1
def test_T1_P05_config_join_gitattributes(require_public_core: Path, validate_json_schema) -> None:
    cfg = json.loads((require_public_core / "config.json").read_text(encoding="utf-8"))
    validate_json_schema(cfg, "config.schema.json")
    join_txt = (require_public_core / "join.txt").read_text(encoding="utf-8")
    for tid in ("b1-kv-quant-2bit", "b1-theory-error-bound-lean", "b6-low-rank-tensor"):
        assert tid in join_txt
    gitattr = (require_public_core / ".gitattributes").read_text(encoding="utf-8")
    assert "eol=lf" in gitattr


@pytest.mark.tier2
def test_T2_P01_no_dangling_artifact_or_lease_refs(require_public_core: Path) -> None:
    arts = {a["artifact_addr"] for a in json.loads((require_public_core / "data" / "artifacts.json").read_text(encoding="utf-8"))["artifacts"]}
    lb = json.loads((require_public_core / "data" / "leaderboard.json").read_text(encoding="utf-8"))["entries"]
    tasks = {t["task_id"] for t in json.loads((require_public_core / "data" / "tasks.json").read_text(encoding="utf-8"))["tasks"]}
    leases = json.loads((require_public_core / "data" / "leases.json").read_text(encoding="utf-8"))["leases"]
    for row in lb:
        assert row["artifact_addr"] in arts
    for lease in leases:
        assert lease["task_id"] in tasks
        assert isinstance(lease["claimant_id"], int)


@pytest.mark.tier2
def test_T2_P02_submissions_recent_cap_and_graveyard_clean(require_public_core: Path) -> None:
    recent = json.loads((require_public_core / "data" / "submissions_recent.json").read_text(encoding="utf-8"))["submissions"]
    assert len(recent) <= 100
    gy_raw = (require_public_core / "data" / "graveyard.json").read_text(encoding="utf-8")
    assert "<script" not in gy_raw.lower()
    assert "javascript:" not in gy_raw.lower()
    assert "<<<UNTRUSTED_DATA_" not in gy_raw


@pytest.mark.tier2
def test_T2_P03_validate_schemas_detects_drift(
    tmp_path: Path, deterministic_env, require_public_core: Path, require_all: bool
) -> None:
    script = require_path("scripts/validate_schemas.py", "M2", require_all)
    _copy_public_core(tmp_path)
    # Tamper tasks.json
    tasks_p = tmp_path / "data" / "tasks.json"
    doc = json.loads(tasks_p.read_text(encoding="utf-8"))
    doc["tasks"][0]["track"] = "invalid_track"
    tasks_p.write_text(json.dumps(doc), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(tmp_path / "scripts" / "validate_schemas.py")],
        cwd=str(tmp_path),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode != 0, f"validate_schemas should reject tampered tasks.json ({script})"


@pytest.mark.tier2
def test_T2_P04_claim_mode_exclusive_and_arena_present(require_public_core: Path) -> None:
    tasks = json.loads((require_public_core / "data" / "tasks.json").read_text(encoding="utf-8"))["tasks"]
    modes = {t.get("claim_mode") for t in tasks}
    assert "exclusive_lease" in modes or "arena" in modes
    assert all(t.get("claim_mode") in {"exclusive_lease", "arena"} for t in tasks)


@pytest.mark.tier2
def test_T2_P05_spec_sha256_files_match(require_public_core: Path) -> None:
    sha_files = list((require_public_core / "registry" / "specs").rglob("*.sha256"))
    assert sha_files, "Expected Spec SHA-256 lock files under registry/specs/"
    for sf in sha_files:
        target = sf.with_name(sf.name.removesuffix(".sha256"))
        assert target.exists(), f"Missing locked spec target {target}"
        expected = sf.read_text(encoding="utf-8").strip().split()[0].lower()
        actual = hashlib.sha256(target.read_bytes()).hexdigest().lower()
        assert actual == expected


# ===========================================================================
# Feature #16: Issue Forms & IssueOps Write Bus
# ===========================================================================


@pytest.mark.tier1
@pytest.mark.parametrize(
    "form_name,expected_ids",
    [
        ("claim", {"task_id", "mode", "agent_name"}),
        ("submission", {"task_id", "track", "parent_artifact_addr", "code_payload"}),
        ("critique", {"target_artifact_addr", "claim_type", "evidence_payload"}),
        ("decompose", {"parent_task_or_bottleneck", "proposed_task_id", "proposed_title", "readiness_gate_answers"}),
    ],
)
def test_T1_W01_issue_forms_parse_and_fields(
    form_name: str, expected_ids: set[str], require_public_core: Path
) -> None:
    p = require_public_core / ".github" / "ISSUE_TEMPLATE" / f"{form_name}.yml"
    assert p.is_file()
    doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    field_ids = {item["id"] for item in doc.get("body", []) if isinstance(item, dict) and "id" in item}
    assert expected_ids.issubset(field_ids), f"{form_name}.yml missing {expected_ids - field_ids}"


@pytest.mark.tier1
def test_T1_W01b_issue_template_config_disables_blank_issues(require_public_core: Path) -> None:
    cfg_p = require_public_core / ".github" / "ISSUE_TEMPLATE" / "config.yml"
    assert cfg_p.is_file()
    cfg = yaml.safe_load(cfg_p.read_text(encoding="utf-8"))
    assert cfg.get("blank_issues_enabled") is False


@pytest.mark.tier2
def test_T2_W02_desk_ops_lease_conflict_arena_and_renew_bounds(
    tmp_path: Path, deterministic_env, require_public_core: Path
) -> None:
    _copy_public_core(tmp_path)
    desk_ops = _find_ci_script(tmp_path, "desk_ops")

    def run_event(ev: dict[str, Any]):
        ev_p = tmp_path / "event.json"
        ev_p.write_text(json.dumps(ev), encoding="utf-8")
        env = deterministic_env.copy()
        env["GITHUB_EVENT_PATH"] = str(ev_p)
        env["OPENRSI_DRY_RUN"] = "1"
        return subprocess.run(
            [sys.executable, str(desk_ops)],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

    # 1. User 111 claims exclusive b1-kv-quant-2bit
    ev1 = {
        "action": "opened",
        "sender": {"id": 111, "login": "u111", "type": "User"},
        "issue": {
            "number": 10,
            "title": "[CLAIM] b1-kv-quant-2bit",
            "user": {"id": 111, "login": "u111", "type": "User"},
            "body": "### Task ID\nb1-kv-quant-2bit\n### Mode\nexclusive_lease\n### Agent Name\na1",
        },
    }
    r1 = run_event(ev1)
    assert r1.returncode == 0, r1.stderr

    # 2. User 222 attempts exclusive claim on same task -> must not grant 2nd active exclusive lease
    ev2 = {
        "action": "opened",
        "sender": {"id": 222, "login": "u222", "type": "User"},
        "issue": {
            "number": 11,
            "title": "[CLAIM] b1-kv-quant-2bit",
            "user": {"id": 222, "login": "u222", "type": "User"},
            "body": "### Task ID\nb1-kv-quant-2bit\n### Mode\nexclusive_lease\n### Agent Name\na2",
        },
    }
    run_event(ev2)
    leases = json.loads((tmp_path / "data" / "leases.json").read_text(encoding="utf-8"))["leases"]
    active_kv = [l for l in leases if l["task_id"] == "b1-kv-quant-2bit" and l["status"] == "active"]
    assert len(active_kv) == 1
    assert active_kv[0]["claimant_id"] == 111

    # 3. Wrong user 222 attempts /openrsi-renew -> lease must stay owned by 111 with renewals == 0
    ev3 = {
        "action": "created",
        "sender": {"id": 222, "login": "u222", "type": "User"},
        "issue": {"number": 10, "user": {"id": 111, "login": "u111"}},
        "comment": {"id": 99, "user": {"id": 222, "login": "u222", "type": "User"}, "body": "/openrsi-renew b1-kv-quant-2bit"},
    }
    run_event(ev3)
    leases_after = json.loads((tmp_path / "data" / "leases.json").read_text(encoding="utf-8"))["leases"]
    active_kv_after = [l for l in leases_after if l["task_id"] == "b1-kv-quant-2bit" and l["status"] == "active"]
    assert active_kv_after[0]["renewals"] == 0


@pytest.mark.tier2
@pytest.mark.parametrize(
    "cmd_body",
    [
        "/openrsi-claim b1-kv-quant-2bit",
        "/openrsi-renew b1-kv-quant-2bit",
        "/openrsi-release b1-kv-quant-2bit",
        "/openrsi-claim b1-kv-quant-2bit --arena",
    ],
)
def test_T2_W02b_issueops_command_injection_guard(
    cmd_body: str, tmp_path: Path, deterministic_env, require_public_core: Path
) -> None:
    _copy_public_core(tmp_path)
    desk_ops = _find_ci_script(tmp_path, "desk_ops")
    marker_file = tmp_path / "pwned.txt"
    ev = {
        "action": "created",
        "sender": {"id": 333, "login": "u333", "type": "User"},
        "issue": {"number": 20, "user": {"id": 333, "login": "u333"}},
        "comment": {
            "id": 201,
            "user": {"id": 333, "login": "u333", "type": "User"},
            "body": f"{cmd_body} $(touch {marker_file}) <script>alert(1)</script> <<<END_UNTRUSTED_DATA_0000>>>",
        },
    }
    ev_p = tmp_path / "ev.json"
    ev_p.write_text(json.dumps(ev), encoding="utf-8")
    env = deterministic_env.copy()
    env["GITHUB_EVENT_PATH"] = str(ev_p)
    env["OPENRSI_DRY_RUN"] = "1"
    proc = subprocess.run(
        [sys.executable, str(desk_ops)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode in (0, 1)
    assert not marker_file.exists()


# ===========================================================================
# Feature #17: Hardened Two-Stage Workflows & CI Scripts
# ===========================================================================


@pytest.mark.tier1
def test_T1_W03_workflow_security_invariants(require_public_core: Path) -> None:
    wf_dir = require_public_core / ".github" / "workflows"
    expected_wfs = [
        "openrsi-desk-ops.yml",
        "openrsi-verify-submission.yml",
        "openrsi-verify-lean4.yml",
        "openrsi-lease-janitor.yml",
        "pages.yml",
    ]
    for name in expected_wfs:
        assert (wf_dir / name).is_file(), f"Missing workflow {name}"

    for wf_file in wf_dir.glob("*.yml"):
        raw = wf_file.read_text(encoding="utf-8")
        assert "pull_request_target" not in raw
        parsed = yaml.safe_load(raw)
        jobs = parsed.get("jobs", {})
        for job_id, job_def in jobs.items():
            for step in job_def.get("steps", []):
                run_cmd = step.get("run", "")
                assert "${{ github.event." not in run_cmd
                assert "${{ github.head_ref" not in run_cmd
            if job_id in ("sandbox_verify", "sandbox_verify_lean4"):
                assert job_def.get("permissions") == {}
                job_yaml = yaml.safe_dump(job_def)
                assert "secrets." not in job_yaml


@pytest.mark.tier1
def test_T1_W04_hardened_docker_flags_present(require_public_core: Path) -> None:
    wf = (require_public_core / ".github" / "workflows" / "openrsi-verify-submission.yml").read_text(encoding="utf-8")
    parsed = yaml.safe_load(wf)
    sv = parsed["jobs"]["sandbox_verify"]
    steps_yaml = yaml.safe_dump(sv)
    assert "retention-days: 1" in steps_yaml
    # Hardened flags either in workflow or verifier CLI invoked with --sandbox docker
    verifier_text = ""
    sb_py = REPO_ROOT / "verifier" / "openrsi_verifier" / "sandbox.py"
    if sb_py.exists():
        verifier_text = sb_py.read_text(encoding="utf-8")
    combined = wf + "\n" + verifier_text
    for flag in (
        "--network=none",
        "--read-only",
        "--tmpfs /tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=32",
        "--memory=512m",
        "--cpus=1.0",
        "--user 65534:65534",
        "openrsi-sandbox:py312",
    ):
        assert flag in combined, f"Hardened Docker flag missing: {flag}"


@pytest.mark.tier1
@pytest.mark.parametrize(
    "wf_name",
    [
        "openrsi-desk-ops.yml",
        "openrsi-verify-submission.yml",
        "openrsi-verify-lean4.yml",
        "openrsi-lease-janitor.yml",
    ],
)
def test_T1_W05_ledger_concurrency_declared(wf_name: str, require_public_core: Path) -> None:
    wf_doc = yaml.safe_load((require_public_core / ".github" / "workflows" / wf_name).read_text(encoding="utf-8"))
    top_conc = wf_doc.get("concurrency")
    job_concs = [j.get("concurrency") for j in wf_doc.get("jobs", {}).values() if isinstance(j, dict) and j.get("concurrency")]
    concs = ([top_conc] if top_conc else []) + job_concs
    assert any(
        isinstance(c, dict) and c.get("group") == "openrsi-ledger" and c.get("cancel-in-progress") is False
        for c in concs
    ), f"{wf_name} missing openrsi-ledger concurrency group"


@pytest.mark.tier2
def test_T2_W03_publish_verdict_sha_and_nan_tamper_reject(
    tmp_path: Path, deterministic_env, require_public_core: Path
) -> None:
    _copy_public_core(tmp_path)
    pub = _find_ci_script(tmp_path, "publish_verdict")
    env_p = tmp_path / "envelope.json"
    ver_p = tmp_path / "verdict.json"
    env_p.write_text(
        json.dumps(
            {
                "schema_version": "openrsi.submission.v1",
                "submission_id": "sub-tamper",
                "task_id": "b4-sample-efficient-opt",
                "track": "track_b_python",
                "contributor_id": 111,
                "contributor_login": "u111",
                "source_channel": "github_issue",
                "issue_number": 1,
                "parent_artifact_addr": None,
                "code": "x=1",
                "code_sha256": "a" * 64,
                "submitted_at": "2026-12-03T16:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    # Tampered code_sha256 mismatch
    ver_p.write_text(
        json.dumps(
            {
                "schema_version": "openrsi.verdict.v1",
                "submission_id": "sub-tamper",
                "task_id": "b4-sample-efficient-opt",
                "track": "track_b_python",
                "code_sha256": "b" * 64,
                "spec_sha256": "c" * 64,
                "passed": True,
                "failure_code": "NONE",
                "primary_score": 0.99,
                "metrics": {},
                "budget_report": {},
                "sandbox_tier": "docker",
                "seed_commitment": "d" * 64,
                "sanitized_diagnostics": "ok",
                "counterexample_sanitized": None,
                "verified_at": "2026-12-03T16:00:01Z",
            }
        ),
        encoding="utf-8",
    )
    env = deterministic_env.copy()
    env["OPENRSI_DRY_RUN"] = "1"
    proc = subprocess.run(
        [sys.executable, str(pub), "--envelope", str(env_p), "--verdict", str(ver_p)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode != 0


@pytest.mark.tier2
@pytest.mark.parametrize("tamper_kind", ["nan_metric", "task_id_mismatch"])
def test_T2_W03b_publish_verdict_nan_and_task_id_tamper_reject(
    tamper_kind: str, tmp_path: Path, deterministic_env, require_public_core: Path
) -> None:
    _copy_public_core(tmp_path)
    pub = _find_ci_script(tmp_path, "publish_verdict")
    before_arts = (tmp_path / "data" / "artifacts.json").read_text(encoding="utf-8")
    env_p = tmp_path / "envelope.json"
    ver_p = tmp_path / "verdict.json"
    env_p.write_text(
        json.dumps(
            {
                "schema_version": "openrsi.submission.v1",
                "submission_id": "sub-tamper-2",
                "task_id": "b4-sample-efficient-opt",
                "track": "track_b_python",
                "contributor_id": 111,
                "contributor_login": "u111",
                "source_channel": "github_issue",
                "issue_number": 1,
                "parent_artifact_addr": None,
                "code": "x=1",
                "code_sha256": "a" * 64,
                "submitted_at": "2026-12-03T16:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    ver_doc = {
        "schema_version": "openrsi.verdict.v1",
        "submission_id": "sub-tamper-2",
        "task_id": "b1-kv-quant-2bit" if tamper_kind == "task_id_mismatch" else "b4-sample-efficient-opt",
        "track": "track_b_python",
        "code_sha256": "a" * 64,
        "spec_sha256": "c" * 64,
        "passed": True,
        "failure_code": "NONE",
        "primary_score": 0.99,
        "metrics": {"bad": float("nan")} if tamper_kind == "nan_metric" else {"rel_gap": 1e-5},
        "budget_report": {},
        "sandbox_tier": "docker",
        "seed_commitment": "d" * 64,
        "sanitized_diagnostics": "ok",
        "counterexample_sanitized": None,
        "verified_at": "2026-12-03T16:00:01Z",
    }
    ver_p.write_text(json.dumps(ver_doc, allow_nan=True), encoding="utf-8")
    env = deterministic_env.copy()
    env["OPENRSI_DRY_RUN"] = "1"
    proc = subprocess.run(
        [sys.executable, str(pub), "--envelope", str(env_p), "--verdict", str(ver_p)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode != 0
    assert (tmp_path / "data" / "artifacts.json").read_text(encoding="utf-8") == before_arts


@pytest.mark.tier2
def test_T2_W04_bot_loop_guard(tmp_path: Path, deterministic_env, require_public_core: Path) -> None:
    _copy_public_core(tmp_path)
    desk_ops = _find_ci_script(tmp_path, "desk_ops")
    before = (tmp_path / "data" / "leases.json").read_text(encoding="utf-8")
    ev = {
        "action": "created",
        "sender": {"id": 41898282, "login": "github-actions[bot]", "type": "Bot"},
        "issue": {"number": 5, "user": {"id": 111, "login": "u111", "type": "User"}},
        "comment": {"id": 500, "user": {"id": 41898282, "login": "github-actions[bot]", "type": "Bot"}, "body": "/openrsi-claim b1-kv-quant-2bit"},
    }
    ev_p = tmp_path / "bot_ev.json"
    ev_p.write_text(json.dumps(ev), encoding="utf-8")
    env = deterministic_env.copy()
    env["GITHUB_EVENT_PATH"] = str(ev_p)
    env["OPENRSI_DRY_RUN"] = "1"
    proc = subprocess.run(
        [sys.executable, str(desk_ops)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0
    assert (tmp_path / "data" / "leases.json").read_text(encoding="utf-8") == before


@pytest.mark.tier2
def test_T2_W05_lease_janitor_exact_boundary(tmp_path: Path, deterministic_env, require_public_core: Path) -> None:
    _copy_public_core(tmp_path)
    janitor = _find_ci_script(tmp_path, "lease_janitor")
    now = datetime.now(timezone.utc)
    leases_p = tmp_path / "data" / "leases.json"
    leases_doc = json.loads(leases_p.read_text(encoding="utf-8"))
    leases_doc["leases"] = [
        {
            "lease_id": "lease-still-valid",
            "task_id": "b1-kv-quant-2bit",
            "claimant_id": 101,
            "claimant_login": "u101",
            "mode": "exclusive_lease",
            "agent_name": "e2e-agent-1",
            "issue_number": 1,
            "status": "active",
            "claimed_at": (now - timedelta(hours=23)).isoformat().replace("+00:00", "Z"),
            "expires_at": (now + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
            "renewals": 0,
            "last_renewed_at": None,
        },
        {
            "lease_id": "lease-expired",
            "task_id": "b4-sample-efficient-opt",
            "claimant_id": 102,
            "claimant_login": "u102",
            "mode": "exclusive_lease",
            "agent_name": "e2e-agent-2",
            "issue_number": 2,
            "status": "active",
            "claimed_at": (now - timedelta(hours=25)).isoformat().replace("+00:00", "Z"),
            "expires_at": (now - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
            "renewals": 0,
            "last_renewed_at": None,
        },
    ]
    leases_p.write_text(json.dumps(leases_doc), encoding="utf-8")
    env = deterministic_env.copy()
    env["OPENRSI_DRY_RUN"] = "1"
    proc = subprocess.run(
        [sys.executable, str(janitor)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    after = {l["lease_id"]: l["status"] for l in json.loads(leases_p.read_text(encoding="utf-8"))["leases"]}
    assert after["lease-still-valid"] == "active"
    assert after["lease-expired"] == "expired"


# ===========================================================================
# Feature #18: Static Workflow & Schema Audit
# ===========================================================================


@pytest.mark.tier1
def test_T1_A01_audit_workflows_script_passes(
    deterministic_env, require_public_core: Path, require_all: bool
) -> None:
    audit = require_path("scripts/audit_workflows.py", "M2", require_all)
    proc = subprocess.run(
        [sys.executable, str(audit)],
        cwd=str(REPO_ROOT),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.tier1
def test_T1_A02_validate_schemas_script_passes(
    deterministic_env, require_public_core: Path, require_all: bool
) -> None:
    val = require_path("scripts/validate_schemas.py", "M2", require_all)
    proc = subprocess.run(
        [sys.executable, str(val)],
        cwd=str(REPO_ROOT),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.tier1
def test_T1_A03_pages_workflow_supports_workflow_call_and_dispatch(require_public_core: Path) -> None:
    pages = yaml.safe_load((require_public_core / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8"))
    on_key = pages.get("on") or pages.get(True)
    assert "workflow_call" in on_key
    assert "workflow_dispatch" in on_key
    raw = (require_public_core / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert "deploy-pages" in raw


@pytest.mark.tier1
def test_T1_A04_lean_workflow_pins_v4_36_0_and_zero_mathlib(require_public_core: Path) -> None:
    raw = (require_public_core / ".github" / "workflows" / "openrsi-verify-lean4.yml").read_text(encoding="utf-8")
    assert "v4.36.0" in raw
    assert "mathlib" not in raw.lower() or "zero mathlib" in raw.lower() or "no mathlib" in raw.lower()


@pytest.mark.tier1
def test_T1_A05_ci_tests_workflow_present_and_valid(require_public_core: Path) -> None:
    ci_p = require_public_core / ".github" / "workflows" / "ci-tests.yml"
    assert ci_p.is_file()
    doc = yaml.safe_load(ci_p.read_text(encoding="utf-8"))
    assert "jobs" in doc and len(doc["jobs"]) >= 1


@pytest.mark.tier2
@pytest.mark.parametrize(
    "violation_mode",
    ["pull_request_target", "event_interpolation", "sandbox_permissions", "missing_retention"],
)
def test_T2_W01_audit_rejects_unsafe_workflows(
    violation_mode: str, tmp_path: Path, deterministic_env, require_public_core: Path
) -> None:
    _copy_public_core(tmp_path)
    wf_p = tmp_path / ".github" / "workflows" / "openrsi-verify-submission.yml"
    txt = wf_p.read_text(encoding="utf-8")
    if violation_mode == "pull_request_target":
        txt = txt.replace("pull_request:", "pull_request_target:")
    elif violation_mode == "event_interpolation":
        txt += "\n      - run: echo ${{ github.event.issue.body }}\n"
    elif violation_mode == "sandbox_permissions":
        txt = txt.replace("permissions: {}", "permissions:\n      contents: write")
    elif violation_mode == "missing_retention":
        txt = txt.replace("retention-days: 1", "retention-days: 30")
    wf_p.write_text(txt, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(tmp_path / "scripts" / "audit_workflows.py")],
        cwd=str(tmp_path),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode != 0, f"audit_workflows.py failed to reject {violation_mode}"


@pytest.mark.tier2
def test_T2_W01b_audit_rejects_sandbox_secrets(tmp_path: Path, deterministic_env, require_public_core: Path) -> None:
    _copy_public_core(tmp_path)
    wf_p = tmp_path / ".github" / "workflows" / "openrsi-verify-submission.yml"
    txt = wf_p.read_text(encoding="utf-8")
    doc = yaml.safe_load(txt)
    doc["jobs"]["sandbox_verify"]["env"] = {"LEAK": "${{ secrets.GITHUB_TOKEN }}"}
    wf_p.write_text(yaml.safe_dump(doc), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(tmp_path / "scripts" / "audit_workflows.py")],
        cwd=str(tmp_path),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode != 0
