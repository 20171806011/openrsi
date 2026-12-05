"""R5 E2E tests for Feature #25: Claiming, Auth UI (A1-A4), Zero-PAT Deep-Links, Classic PAT Guard & BYOA Hub."""

from __future__ import annotations

import json
import re
import urllib.parse

import pytest
from playwright.sync_api import expect

pytestmark = [pytest.mark.r5, pytest.mark.playwright]


def _route_gh_user(route, *, scopes: str) -> None:
    req_hdrs = route.request.headers.get("access-control-request-headers")
    allow_headers = req_hdrs if req_hdrs else "Authorization, Content-Type, X-GitHub-Api-Version"
    cors_headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": allow_headers,
        "Access-Control-Expose-Headers": "X-OAuth-Scopes",
    }
    if route.request.method == "OPTIONS":
        route.fulfill(status=204, headers=cors_headers, body="")
        return
    route.fulfill(
        status=200,
        headers={**cors_headers, "Content-Type": "application/json", "X-OAuth-Scopes": scopes},
        body=json.dumps({"id": 216461223, "login": "20171806011"}),
    )


@pytest.mark.tier1
def test_f25_t1_leases_view_renders_active_and_arena_leases(spa_static_server, playwright_browser) -> None:
    leases_data = {
        "leases.json": {
            "schema_version": "openrsi.leases.v1",
            "updated_at": "2026-12-03T16:00:00Z",
            "default_ttl_hours": 24,
            "max_renewals": 3,
            "leases": [
                {
                    "lease_id": "lease-demo-1",
                    "task_id": "b1-kv-quant-2bit",
                    "claimant_id": 216461223,
                    "claimant_login": "20171806011",
                    "mode": "exclusive_lease",
                    "agent_name": "demo-agent",
                    "issue_number": 1,
                    "status": "active",
                    "claimed_at": "2026-12-03T15:00:00Z",
                    "expires_at": "2026-12-04T15:00:00Z",
                    "renewals": 0,
                    "last_renewed_at": None,
                }
            ],
        }
    }
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=leases_data) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/leases", wait_until="networkidle")
        expect(page.locator("main")).to_contain_text("b1-kv-quant-2bit", timeout=10000)
        expect(page.locator("main")).to_contain_text("20171806011", timeout=10000)
        txt = page.locator("main").inner_text()
        assert "b1-kv-quant-2bit" in txt
        assert "20171806011" in txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f25_t1_auth_modal_shows_a1_to_a4_and_github_native_options(
    spa_static_server, live_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": live_server["base_url"]}) as url:
        page = playwright_browser["page"]
        page.goto(url, wait_until="networkidle")
        auth_btn = page.locator("button:has-text('Sign in'), button:has-text('Auth'), button:has-text('登录'), [data-testid='open-auth']")
        auth_btn.first.wait_for(state="visible", timeout=10000)
        assert auth_btn.count() >= 1, "Missing auth trigger button"
        auth_btn.first.click()
        expect(page.locator("body")).to_contain_text(re.compile(r"PKCE|OAuth", re.IGNORECASE), timeout=10000)
        expect(page.locator("body")).to_contain_text(re.compile(r"Device|设备", re.IGNORECASE), timeout=10000)
        expect(page.locator("body")).to_contain_text(re.compile(r"Token|令牌", re.IGNORECASE), timeout=10000)
        expect(page.locator("body")).to_contain_text(re.compile(r"Challenge|挑战", re.IGNORECASE), timeout=10000)
        modal_txt = page.locator("body").inner_text()
        assert "PKCE" in modal_txt or "OAuth" in modal_txt
        assert "Device" in modal_txt or "设备" in modal_txt
        assert "Token" in modal_txt or "令牌" in modal_txt
        assert "Challenge" in modal_txt or "挑战" in modal_txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
@pytest.mark.parametrize("template", ["claim", "submission", "critique", "decompose"])
def test_f25_t1_zero_pat_deeplink_matches_issue_template(
    template: str, spa_static_server, playwright_browser, payloads
) -> None:
    route_map = {
        "claim": "#/tasks/b1-kv-quant-2bit",
        "submission": "#/submit/b1-kv-quant-2bit",
        "critique": "#/critiques",
        "decompose": "#/decompose",
    }
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}{route_map[template]}", wait_until="networkidle")
        if template == "decompose":
            p = payloads.VALID_DECOMPOSE_PAYLOAD
            for sel, val in (
                ("[name='proposed_task_id'], [data-testid='proposed-task-id']", p["proposed_task_id"]),
                ("[name='proposed_title'], [data-testid='proposed-title']", p["proposed_title"]),
                ("[name='step1_exact_metric'], [data-testid='gate-step-1']", p["step1_exact_metric"]),
                ("[name='step2_bounded_budget'], [data-testid='gate-step-2']", p["step2_bounded_budget"]),
                ("[name='step3_falsifiable_oracle'], [data-testid='gate-step-3']", p["step3_falsifiable_oracle"]),
                ("[name='step4_nontrivial_baseline'], [data-testid='gate-step-4']", p["step4_nontrivial_baseline"]),
            ):
                loc = page.locator(sel)
                loc.first.wait_for(state="visible", timeout=10000)
                assert loc.count() >= 1, f"Missing decompose form input: {sel}"
                loc.first.fill(val)
        elif template == "critique":
            tgt = page.locator("[name='target_artifact_addr'], [data-testid='critique-target']")
            tgt.first.wait_for(state="visible", timeout=10000)
            assert tgt.count() >= 1, "Missing critique target input"
            tgt.first.fill("[[rsi:b1-kv-quant-2bit:0001]]")
            evd = page.locator("[name='evidence_payload'], [data-testid='critique-evidence']")
            evd.first.wait_for(state="visible", timeout=10000)
            assert evd.count() >= 1, "Missing critique evidence input"
            evd.first.fill("Counterexample evidence")
        elif template == "submission":
            ta = page.locator("textarea")
            ta.first.wait_for(state="visible", timeout=10000)
            assert ta.count() >= 1, "Missing submission code textarea"
            ta.first.fill("def compress_keys(k): return b''")

        links = page.locator(f"a[href*='github.com/20171806011/openrsi/issues/new'][href*='{template}.yml']")
        expect(links.first).to_be_visible(timeout=10000)
        assert links.count() >= 1, f"Missing Zero-PAT Deep-Link for {template}.yml"
        href = links.first.get_attribute("href") or ""
        parsed = urllib.parse.urlparse(href)
        qs = urllib.parse.parse_qs(parsed.query)
        assert qs.get("template") == [f"{template}.yml"]
        if template == "decompose":
            assert payloads.VALID_DECOMPOSE_PAYLOAD["proposed_task_id"] in href
        elif template == "critique":
            assert "rsi%3Ab1-kv-quant-2bit%3A0001" in href or "rsi:b1-kv-quant-2bit:0001" in href
        elif template in ("claim", "submission"):
            assert "b1-kv-quant-2bit" in href
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f25_t1_classic_pat_stored_exclusively_in_session_storage(
    spa_static_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.route("https://api.github.com/user", lambda r: _route_gh_user(r, scopes="public_repo"))
        page.goto(url, wait_until="networkidle")
        auth_btn = page.locator("button:has-text('Sign in'), button:has-text('Auth'), button:has-text('登录'), [data-testid='open-auth']")
        auth_btn.first.wait_for(state="visible", timeout=10000)
        assert auth_btn.count() >= 1
        auth_btn.first.click()
        pat_in = page.locator("input[placeholder*='ghp_'], input[type='password'], [data-testid='pat-input']")
        pat_in.first.wait_for(state="visible", timeout=10000)
        assert pat_in.count() >= 1
        pat_in.first.fill("ghp_validtesttoken123456")
        save_btn = page.locator("button:has-text('Save'), button:has-text('Connect'), button:has-text('Verify'), button:has-text('确认'), button:has-text('保存')")
        assert save_btn.count() >= 1
        save_btn.first.click()
        page.wait_for_function("() => JSON.stringify(window.sessionStorage).includes('ghp_validtesttoken123456')", timeout=10000)
        ss_dump = page.evaluate("() => JSON.stringify(window.sessionStorage)")
        ls_dump = page.evaluate("() => JSON.stringify(window.localStorage)")
        cookies = page.evaluate("() => document.cookie")
        assert "ghp_validtesttoken123456" in ss_dump
        assert "ghp_validtesttoken123456" not in ls_dump
        assert "ghp_validtesttoken123456" not in cookies
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f25_t1_contributor_profile_route_renders_numeric_id_and_contributions(
    spa_static_server, playwright_browser
) -> None:
    now = "2026-12-03T16:00:00Z"
    profile_data = {
        "artifacts.json": {
            "schema_version": "openrsi.artifacts.v1",
            "updated_at": now,
            "artifacts": [
                {
                    "artifact_addr": "[[rsi:b1-kv-quant-2bit:0001]]",
                    "task_id": "b1-kv-quant-2bit",
                    "submission_id": "sub-profile-0001",
                    "contributor_id": 216461223,
                    "contributor_login": "20171806011",
                    "parent_addr": None,
                    "code_sha256": "a" * 64,
                    "spec_sha256": "b" * 64,
                    "verdict_sha256": "c" * 64,
                    "primary_score": 0.94,
                    "metrics": {"pearson_r": 0.94},
                    "registry_path": "registry/artifacts/b1-kv-quant-2bit/rsi-b1-kv-quant-2bit-0001.json",
                    "created_at": now,
                    "falsified": False,
                    "critique_ids": [],
                }
            ],
        },
        "leaderboard.json": {
            "schema_version": "openrsi.leaderboard.v1",
            "updated_at": now,
            "entries": [
                {
                    "task_id": "b1-kv-quant-2bit",
                    "artifact_addr": "[[rsi:b1-kv-quant-2bit:0001]]",
                    "submission_id": "sub-profile-0001",
                    "contributor_id": 216461223,
                    "contributor_login": "20171806011",
                    "track": "track_b_python",
                    "primary_score": 0.94,
                    "secondary_metrics": {"pearson_r": 0.94},
                    "resource_footprint": {"bytes": 32780, "runtime_ms": 120.0},
                    "is_sota": True,
                    "is_pareto": True,
                    "verified_at": now,
                }
            ],
            "pareto_frontiers": {"b1-kv-quant-2bit": ["[[rsi:b1-kv-quant-2bit:0001]]"]},
        },
        "leases.json": {
            "schema_version": "openrsi.leases.v1",
            "updated_at": now,
            "default_ttl_hours": 24,
            "max_renewals": 3,
            "leases": [
                {
                    "lease_id": "lease-profile-1",
                    "task_id": "b1-kv-quant-2bit",
                    "claimant_id": 216461223,
                    "claimant_login": "20171806011",
                    "mode": "exclusive_lease",
                    "agent_name": "profile-agent",
                    "issue_number": 1,
                    "status": "active",
                    "claimed_at": now,
                    "expires_at": "2026-12-04T16:00:00Z",
                    "renewals": 0,
                    "last_renewed_at": None,
                }
            ],
        },
    }
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=profile_data) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/profile/216461223", wait_until="networkidle")
        expect(page.locator("main")).to_contain_text("20171806011", timeout=10000)
        expect(page.locator("main")).to_contain_text("216461223", timeout=10000)
        expect(page.locator("main")).to_contain_text(re.compile(r"b1-kv-quant-2bit|\[\[rsi:"), timeout=10000)
        assert page.locator("main").count() >= 1
        txt = page.locator("main").inner_text()
        assert "20171806011" in txt
        assert "216461223" in txt
        assert "b1-kv-quant-2bit" in txt or "[[rsi:" in txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f25_t1_byoa_hub_displays_join_cli_and_mcp_instructions(
    spa_static_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/byoa", wait_until="networkidle")
        expect(page.locator("main")).to_contain_text("join.txt", timeout=10000)
        expect(page.locator("main")).to_contain_text("openrsi-cli", timeout=10000)
        expect(page.locator("main")).to_contain_text("openrsi-mcp", timeout=10000)
        txt = page.locator("main").inner_text()
        assert "join.txt" in txt
        assert "openrsi-cli" in txt
        assert "openrsi-mcp" in txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f25_t1_submit_view_accepts_code_and_parent_artifact(
    spa_static_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/submit/b1-kv-quant-2bit", wait_until="networkidle")
        page.locator("textarea").first.wait_for(state="visible", timeout=10000)
        expect(page.locator("main")).to_contain_text("b1-kv-quant-2bit", timeout=10000)
        assert page.locator("textarea").count() >= 1
        assert "b1-kv-quant-2bit" in page.locator("main").inner_text()
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
def test_f25_t2_fine_grained_pat_guard_rejects_github_pat_prefix(
    spa_static_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        gh_calls = []
        page.route("https://api.github.com/**", lambda r: (gh_calls.append(r.url), r.abort()))
        page.goto(url, wait_until="networkidle")
        auth_btn = page.locator("button:has-text('Sign in'), button:has-text('Auth'), button:has-text('登录'), [data-testid='open-auth']")
        auth_btn.first.wait_for(state="visible", timeout=10000)
        assert auth_btn.count() >= 1
        auth_btn.first.click()
        pat_in = page.locator("input[placeholder*='ghp_'], input[type='password'], [data-testid='pat-input']")
        pat_in.first.wait_for(state="visible", timeout=10000)
        assert pat_in.count() >= 1
        pat_in.first.fill("github_pat_11ABCDEF0123456789")
        save_btn = page.locator("button:has-text('Save'), button:has-text('Connect'), button:has-text('Verify'), button:has-text('确认'), button:has-text('保存')")
        assert save_btn.count() >= 1
        save_btn.first.click()
        expect(page.locator("body")).to_contain_text(re.compile(r"classic|public_repo|fine-grained|经典", re.IGNORECASE), timeout=10000)
        assert gh_calls == []
        assert "github_pat_11ABCDEF0123456789" not in page.evaluate("() => JSON.stringify(window.sessionStorage)")
        body_txt = page.locator("body").inner_text().lower()
        assert "classic" in body_txt or "public_repo" in body_txt or "fine-grained" in body_txt or "经典" in body_txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
def test_f25_t2_classic_pat_without_public_repo_scope_rejected(
    spa_static_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        gh_calls: list[str] = []

        def _handle(route):
            if route.request.method != "OPTIONS":
                gh_calls.append(route.request.url)
            _route_gh_user(route, scopes="read:user")

        page.route("https://api.github.com/user", _handle)
        page.goto(url, wait_until="networkidle")
        auth_btn = page.locator("button:has-text('Sign in'), button:has-text('Auth'), button:has-text('登录'), [data-testid='open-auth']")
        auth_btn.first.wait_for(state="visible", timeout=10000)
        assert auth_btn.count() >= 1
        auth_btn.first.click()
        pat_in = page.locator("input[placeholder*='ghp_'], input[type='password'], [data-testid='pat-input']")
        pat_in.first.wait_for(state="visible", timeout=10000)
        assert pat_in.count() >= 1
        pat_in.first.fill("ghp_noscope123")
        save_btn = page.locator("button:has-text('Save'), button:has-text('Connect'), button:has-text('Verify'), button:has-text('确认'), button:has-text('保存')")
        assert save_btn.count() >= 1
        save_btn.first.click()
        expect(page.locator("body")).to_contain_text(re.compile(r"public_repo|scope|权限", re.IGNORECASE), timeout=10000)
        assert len(gh_calls) >= 1, "Expected GitHub /user scope verification request to be issued"
        assert "ghp_noscope123" not in page.evaluate("() => JSON.stringify(window.sessionStorage)")
        body_txt = page.locator("body").inner_text().lower()
        assert "public_repo" in body_txt or "scope" in body_txt or "权限" in body_txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
def test_f25_t2_empty_pat_rejected_without_network_call(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        gh_calls = []
        page.route("https://api.github.com/**", lambda r: (gh_calls.append(r.url), r.abort()))
        page.goto(url, wait_until="networkidle")
        auth_btn = page.locator("button:has-text('Sign in'), button:has-text('Auth'), button:has-text('登录'), [data-testid='open-auth']")
        auth_btn.first.wait_for(state="visible", timeout=10000)
        assert auth_btn.count() >= 1
        auth_btn.first.click()
        pat_in = page.locator("input[placeholder*='ghp_'], input[type='password'], [data-testid='pat-input']")
        pat_in.first.wait_for(state="visible", timeout=10000)
        assert pat_in.count() >= 1
        pat_in.first.fill("   ")
        save_btn = page.locator("button:has-text('Save'), button:has-text('Connect'), button:has-text('Verify'), button:has-text('确认'), button:has-text('保存')")
        assert save_btn.count() >= 1
        if not save_btn.first.is_disabled():
            save_btn.first.click()
        page.wait_for_timeout(150)
        assert gh_calls == []
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
def test_f25_t2_logout_purges_session_storage_pat(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.route("https://api.github.com/user", lambda r: _route_gh_user(r, scopes="public_repo"))
        page.goto(url, wait_until="networkidle")
        auth_btn = page.locator("button:has-text('Sign in'), button:has-text('Auth'), button:has-text('登录'), [data-testid='open-auth']")
        auth_btn.first.wait_for(state="visible", timeout=10000)
        assert auth_btn.count() >= 1
        auth_btn.first.click()
        pat_in = page.locator("input[placeholder*='ghp_'], input[type='password'], [data-testid='pat-input']")
        pat_in.first.wait_for(state="visible", timeout=10000)
        assert pat_in.count() >= 1
        pat_in.first.fill("ghp_clearme123")
        save_btn = page.locator("button:has-text('Save'), button:has-text('Connect'), button:has-text('Verify'), button:has-text('确认'), button:has-text('保存')")
        assert save_btn.count() >= 1
        save_btn.first.click()
        page.wait_for_function("() => JSON.stringify(window.sessionStorage).includes('ghp_clearme123')", timeout=10000)
        assert "ghp_clearme123" in page.evaluate("() => JSON.stringify(window.sessionStorage)")
        logout_btn = page.locator("button:has-text('Sign out'), button:has-text('Logout'), button:has-text('Clear'), button:has-text('退出'), button:has-text('清除')")
        logout_btn.first.wait_for(state="visible", timeout=10000)
        assert logout_btn.count() >= 1
        logout_btn.first.click()
        page.wait_for_function("() => !JSON.stringify(window.sessionStorage).includes('ghp_clearme123')", timeout=10000)
        assert "ghp_clearme123" not in page.evaluate("() => JSON.stringify(window.sessionStorage)")
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
def test_f25_t2_exclusively_leased_task_blocks_duplicate_exclusive_claim_ui(
    spa_static_server, playwright_browser
) -> None:
    leased_tasks = {
        "tasks.json": {
            "schema_version": "openrsi.tasks.v1",
            "updated_at": "2026-12-03T16:00:00Z",
            "tasks": [
                {
                    "task_id": "b1-kv-quant-2bit",
                    "bottleneck_id": "B1",
                    "title": "2-Bit KV Cache Quantization",
                    "title_zh": "2比特KV缓存量化",
                    "description": "Quantize attention keys to <= 2.00 bpc + 256B.",
                    "description_zh": "将注意力键量化至不超过2比特/通道及256字节。",
                    "track": "track_b_python",
                    "claim_mode": "exclusive_lease",
                    "arena_fallback": False,
                    "status": "leased",
                    "active_lease_id": "lease-999",
                    "active_claimant_login": "other_holder",
                    "active_claimant_id": 99999,
                    "crowding_score": 2,
                    "budget": {"time_limit_s": 30, "memory_mb": 512},
                    "api_signature": {"functions": ["compress_keys", "estimate_scores"], "entrypoint_module": "solution"},
                    "metrics": {"primary_metric": "pearson_r", "direction": "max", "pass_threshold": 0.9, "sota_value": 0.94},
                    "spec_sha256": "a" * 64,
                    "companion_task_id": None,
                    "parent_artifact_addr": None,
                }
            ],
        }
    }
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=leased_tasks) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/tasks/b1-kv-quant-2bit", wait_until="networkidle")
        expect(page.locator("main")).to_contain_text(re.compile(r"other_holder|leased|已认领", re.IGNORECASE), timeout=10000)
        txt = page.locator("main").inner_text()
        assert "other_holder" in txt or "leased" in txt.lower() or "已认领" in txt
        assert page.locator("a[href*='claim.yml']:not([aria-disabled='true']):not([disabled])").count() == 0
        assert (
            page.locator(
                "main button:has-text('Claim'):not([disabled]):not([aria-disabled='true']), "
                "main button:has-text('认领'):not([disabled]):not([aria-disabled='true']), "
                "[data-testid='claim-exclusive-btn']:not([disabled]):not([aria-disabled='true'])"
            ).count()
            == 0
        )
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
def test_f25_t2_oversized_submission_payload_warns_before_deeplink(
    spa_static_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/submit/b1-kv-quant-2bit", wait_until="networkidle")
        ta = page.locator("textarea").first
        ta.wait_for(state="visible", timeout=10000)
        ta.fill("x" * 70000)
        expect(page.locator("main")).to_contain_text(re.compile(r"pr|cli|limit|size|超", re.IGNORECASE), timeout=10000)
        txt = page.locator("main").inner_text().lower()
        assert "pr" in txt or "cli" in txt or "limit" in txt or "size" in txt or "超" in txt
        assert playwright_browser["pageerrors"] == []
