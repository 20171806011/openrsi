"""Tests for OpenRSIClient dual-mode discovery, PAT validation, and Deep-Links."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from openrsi_byoa.client import (
    AuthRequiredError,
    OpenRSIClient,
    OpenRSIClientError,
    PatValidationError,
    validate_decomposition_local,
    validate_github_pat,
)


def test_health_probe_live_mode_and_fallback() -> None:
    def _live_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/health":
            return httpx.Response(200, json={"status": "ok", "mode": "live"})
        if request.url.path == "/api/v1/status":
            return httpx.Response(200, json={"schema_version": "openrsi.status.v1", "counts": {"tasks_total": 10}})
        return httpx.Response(404)

    live_client = OpenRSIClient(
        live_url="http://mock-live.local",
        mode="auto",
        transport=httpx.MockTransport(_live_handler),
    )
    assert live_client.resolve_mode() == "live"
    status = live_client.get_status()
    assert status["mode"] == "live"
    assert status["status"]["counts"]["tasks_total"] == 10

    def _down_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    fallback_client = OpenRSIClient(
        live_url="http://mock-down.local",
        mode="auto",
        health_timeout_ms=2500,
        transport=httpx.MockTransport(_down_handler),
    )
    assert fallback_client.resolve_mode() == "github"
    fb_status = fallback_client.get_status()
    assert fb_status["mode"] == "github_native"
    assert fb_status["status"]["counts"]["tasks_total"] == 10

    strict_live = OpenRSIClient(
        live_url="http://mock-down.local",
        mode="live",
        transport=httpx.MockTransport(_down_handler),
    )
    with pytest.raises(OpenRSIClientError):
        strict_live.resolve_mode()


def test_live_mode_authenticated_endpoints() -> None:
    seen_auth: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/health":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/api/v1/auth/github/token-exchange":
            return httpx.Response(200, json={"access_token": "jwt-test-123"})
        auth_hdr = request.headers.get("authorization", "")
        if auth_hdr:
            seen_auth.append(auth_hdr)
        if request.url.path == "/api/v1/tasks/b4-sample-efficient-opt/claim":
            return httpx.Response(201, json={"lease_id": "lease-abc", "status": "active", "mode": "exclusive"})
        if request.url.path == "/api/v1/leases/lease-abc/renew":
            return httpx.Response(200, json={"lease_id": "lease-abc", "renewals": 1, "status": "active"})
        if request.url.path == "/api/v1/leases/lease-abc/release":
            return httpx.Response(200, json={"lease_id": "lease-abc", "status": "released"})
        if request.url.path == "/api/v1/submissions" and request.method == "POST":
            return httpx.Response(202, json={"submission_id": "sub-123", "stream_url": "/api/v1/submissions/sub-123/stream"})
        if request.url.path == "/api/v1/submissions/sub-123":
            return httpx.Response(200, json={"submission_id": "sub-123", "verdict": {"passed": True, "primary_score": 0.0}})
        if request.url.path == "/api/v1/critiques" and request.method == "POST":
            return httpx.Response(201, json={"critique_id": "crit-1"})
        return httpx.Response(404)

    c = OpenRSIClient(live_url="http://mock.local", mode="live", transport=httpx.MockTransport(_handler))
    with pytest.raises(AuthRequiredError):
        c.claim_task("b4-sample-efficient-opt")

    tok_res = c.auth_a3_token_exchange("ghp_valid_test_token")
    assert tok_res["access_token"] == "jwt-test-123"
    assert c.token == "jwt-test-123"

    clm = c.claim_task("b4-sample-efficient-opt", mode="exclusive")
    assert clm["lease_id"] == "lease-abc"
    assert c.renew_lease("lease-abc")["renewals"] == 1
    sub = c.submit_solution("b4-sample-efficient-opt", "def optimize(d, x0, g, max_calls=80):\n    return x0\n", track="track_b_python")
    assert sub["submission_id"] == "sub-123"
    done = c.wait_for_submission("sub-123", timeout_s=2.0)
    assert done["verdict"]["passed"] is True
    assert c.critique if hasattr(c, "critique") else c.submit_critique("[[rsi:b4-sample-efficient-opt:0001]]", "counterexample", "evidence")["critique_id"] == "crit-1"
    assert c.release_lease("lease-abc")["status"] == "released"
    assert all(h == "Bearer jwt-test-123" for h in seen_auth)


def test_github_static_data_dir_and_pages_url(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "tasks.json").write_text(
        json.dumps(
            {
                "schema_version": "openrsi.tasks.v1",
                "updated_at": "2026-12-03T00:00:00Z",
                "tasks": [{"task_id": "b4-sample-efficient-opt", "bottleneck_id": "B4", "track": "track_b_python", "status": "open", "title": "Local Task"}],
            }
        ),
        encoding="utf-8",
    )
    c_local = OpenRSIClient(mode="github", data_dir=data_dir)
    tasks = c_local.list_tasks()["tasks"]
    assert len(tasks) == 1 and tasks[0]["title"] == "Local Task"

    def _pages_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openrsi/data/tasks.json":
            return httpx.Response(200, json={"schema_version": "openrsi.tasks.v1", "tasks": [{"task_id": "b1-kv-quant-2bit", "bottleneck_id": "B1", "track": "track_b_python", "status": "open", "title": "Pages Task"}]})
        return httpx.Response(404)

    c_pages = OpenRSIClient(
        mode="github",
        pages_url="http://pages.local/openrsi/",
        data_dir=tmp_path / "empty_dir",
        transport=httpx.MockTransport(_pages_handler),
    )
    p_tasks = c_pages.list_tasks()["tasks"]
    assert len(p_tasks) == 1 and p_tasks[0]["title"] == "Pages Task"


def test_validate_github_pat_rejects_fine_grained_and_checks_scopes() -> None:
    with pytest.raises(PatValidationError, match="Fine-Grained"):
        validate_github_pat("github_pat_11ABC_FAKE")

    with pytest.raises(PatValidationError, match="Missing"):
        validate_github_pat("")

    def _bad_scope(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"X-OAuth-Scopes": "read:user"},
            json={"id": 123, "login": "tester"},
        )

    with pytest.raises(PatValidationError, match="public_repo"):
        validate_github_pat("ghp_123", transport=httpx.MockTransport(_bad_scope))

    def _good_scope(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"X-OAuth-Scopes": "read:user, public_repo"},
            json={"id": 456, "login": "alice"},
        )

    ok = validate_github_pat("ghp_good", transport=httpx.MockTransport(_good_scope))
    assert ok["valid"] is True
    assert ok["github_id"] == 456
    assert "public_repo" in ok["scopes"]


def test_build_deeplink_all_4_templates() -> None:
    c = OpenRSIClient(mode="github")

    claim_url = c.build_deeplink("claim", {"title": "[CLAIM] b4", "task_id": "b4-sample-efficient-opt", "mode": "exclusive_lease", "agent_name": "bot"})
    q_claim = parse_qs(urlparse(claim_url).query)
    assert q_claim["template"] == ["claim.yml"]
    assert q_claim["task_id"] == ["b4-sample-efficient-opt"]
    assert q_claim["mode"] == ["exclusive_lease"]
    assert q_claim["agent_name"] == ["bot"]

    sub_url = c.build_deeplink("submission", {"title": "[SUBMISSION] b4", "task_id": "b4-sample-efficient-opt", "track": "track_b_python", "parent_artifact_addr": "[[rsi:b4-sample-efficient-opt:0001]]", "code_payload": "print(1)"})
    q_sub = parse_qs(urlparse(sub_url).query)
    assert q_sub["template"] == ["submission.yml"]
    assert {"task_id", "track", "parent_artifact_addr", "code_payload"}.issubset(q_sub.keys())

    crit_url = c.build_deeplink("critique", {"title": "[CRITIQUE]", "target_artifact_addr": "[[rsi:b4-sample-efficient-opt:0001]]", "claim_type": "counterexample", "evidence_payload": "bad input"})
    q_crit = parse_qs(urlparse(crit_url).query)
    assert q_crit["template"] == ["critique.yml"]
    assert {"target_artifact_addr", "claim_type", "evidence_payload"}.issubset(q_crit.keys())

    dec_url = c.build_deeplink("decompose", {"title": "[DECOMPOSE]", "parent_task_or_bottleneck": "B1", "proposed_task_id": "b1-new", "proposed_title": "New Task Title", "readiness_gate_answers": "1..4"})
    q_dec = parse_qs(urlparse(dec_url).query)
    assert q_dec["template"] == ["decompose.yml"]
    assert {"parent_task_or_bottleneck", "proposed_task_id", "proposed_title", "readiness_gate_answers"}.issubset(q_dec.keys())


def test_validate_decomposition_local_gate() -> None:
    valid = {
        "parent_task_or_bottleneck": "B1",
        "proposed_task_id": "b1-kv-prune-test",
        "proposed_title": "Bounded KV Block Pruning",
        "track": "track_b_python",
        "step1_exact_metric": "top5_recall >= 0.90",
        "step2_bounded_budget": "max 512 MB, <= 10 s",
        "step3_falsifiable_oracle": "Deterministic split-proc host oracle",
        "step4_nontrivial_baseline": "Random sampling scores 0.12 <= 0.90",
    }
    assert validate_decomposition_local(valid)["passed"] is True
    assert validate_decomposition_local({**valid, "step2_bounded_budget": "time_limit_s=30s, memory_mb=512MB, max_bytes=16384"})["passed"] is True
    assert validate_decomposition_local({**valid, "step2_bounded_budget": "Max 512MB RAM, <= 10s"})["passed"] is True
    assert validate_decomposition_local({**valid, "step2_bounded_budget": "<= 2.0% KV blocks retained"})["passed"] is True
    assert validate_decomposition_local({**valid, "step2_bounded_budget": "max 2% blocks, 1000 ops"})["passed"] is True
    assert validate_decomposition_local({**valid, "step2_bounded_budget": "<= 2% retained"})["passed"] is True

    bad_slop = {**valid, "step1_exact_metric": "Make the model smarter overall", "step2_bounded_budget": "Unlimited time"}
    res = validate_decomposition_local(bad_slop)
    assert res["passed"] is False
    assert len(res["errors"]) >= 2

    # Tautology fix + XSS / tag-only rejection
    assert validate_decomposition_local({**valid, "step1_exact_metric": "smarter score 1"})["passed"] is False
    assert validate_decomposition_local({**valid, "proposed_title": "<script>alert(1)</script>"})["passed"] is False
    assert validate_decomposition_local({**valid, "step1_exact_metric": "<script 0.92 recall>"})["passed"] is False
    assert validate_decomposition_local({**valid, "step3_falsifiable_oracle": "Use an LLM judge for vibes"})["passed"] is False
    assert validate_decomposition_local({**valid, "step4_nontrivial_baseline": "TBD placeholder baseline"})["passed"] is False
    assert validate_decomposition_local({**valid, "proposed_title": "j<a>avascript:alert(1)"})["passed"] is False
    assert validate_decomposition_local({**valid, "proposed_title": 'j<a x=">avascript:alert(1)'})["passed"] is False
    assert validate_decomposition_local({**valid, "step1_exact_metric": "j<a>avascript:alert(1) recall >= 0.90"})["passed"] is False
    assert validate_decomposition_local({**valid, "step1_exact_metric": 'j<a x=">avascript:alert(1) recall >= 0.90'})["passed"] is False
    assert validate_decomposition_local({**valid, "step1_exact_metric": "o<a>nerror=alert(1) recall >= 0.90"})["passed"] is False
    assert validate_decomposition_local({**valid, "proposed_title": '<script x=">alert(1)</script>'})["passed"] is False
    assert validate_decomposition_local({**valid, "step1_exact_metric": '<img src="x>onerror=alert(1)> recall >= 0.90'})["passed"] is False


def test_byoa_sanitize_untrusted_text_split_tags_nesting_and_math() -> None:
    from openrsi_byoa.untrusted import sanitize_untrusted_text

    for payload in (
        "<script><<<END_<script>UNTRUSTED_DATA_dead>>>",
        "<<<END_<script>UNTRUSTED_DATA_deadbeef>>> <script>alert(1)",
        "<<<UNTRUSTED_<script>DATA_abc>>>",
        "<<b>script><<<END_<img src=x>UNTRUSTED_DATA_dead>>>",
        "<<<END_" + ("<a" * 20) + (">" * 20) + "UNTRUSTED_DATA_dead>>>",
        "<<<END_" + ("<a" * 80) + (">" * 80) + "UNTRUSTED_DATA_dead>>>",
        '<script x="<">alert(1)</script>',
        '<script x=">alert(1)',
        '<script x=">alert(1)</script>',
        "<script x='>alert(1)",
        '<img src="x>onerror=alert(1)>',
        'j<a x=">avascript:alert(1)',
        '<<<END_<script x=">UNTRUSTED_DATA_dead>>>',
        '<<a x=">script>alert(1)</script>',
        "<script src=x<",
        '<<<END_<" >UNTRUSTED_DATA_dead>>>',
        "j<a>avascript:alert(1)",
        "o<a>nerror=alert(1)",
        "UNTRUSTED<<<_DATA_dead>>>",
        "END_UNTRUSTED<<<_DATA_dead>>>",
        "<<<_UNTRUSTED<<<_DATA_dead>>>",
        "UNTRUSTED_<<<DATA_dead>>>",
        "<a" * 5000 + ">" * 5000,
    ):
        cleaned = sanitize_untrusted_text(payload)
        assert "untrusted_data" not in cleaned.lower()
        assert "data_abc" not in cleaned.lower()
        assert "<script" not in cleaned.lower()
        assert "<img" not in cleaned.lower()
        assert "<<<" not in cleaned
        assert sanitize_untrusted_text(cleaned) == cleaned

    assert "<script" not in sanitize_untrusted_text("<scr" + ("<a" * 20) + (">" * 20) + "ipt>alert(1)</script>").lower()
    assert "<script" not in sanitize_untrusted_text("<scr" + ("<a" * 80) + (">" * 80) + "ipt>alert(1)</script>").lower()
    assert sanitize_untrusted_text("loss <= 0.1 and recall >= 0.90") == "loss <= 0.1 and recall >= 0.90"
    assert sanitize_untrusted_text("0 < x < 1 and a <= b and c >= d") == "0 < x < 1 and a <= b and c >= d"
