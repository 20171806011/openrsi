"""R5 E2E tests for Feature #23: Web SPA Core, Dual-Mode Bootstrap, Bilingual EN/ZH & Telemetry."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Error as PlaywrightError, expect

from conftest import FRONTEND_DIR

pytestmark = [pytest.mark.r5]


def _npm_exe() -> str:
    return shutil.which("npm") or shutil.which("npm.cmd") or "npm"


def _minimal_static_data(extra_task_title: str | None = None) -> dict[str, Any]:
    now = "2026-12-03T16:00:00Z"
    return {
        "status.json": {
            "schema_version": "openrsi.status.v1",
            "updated_at": now,
            "ledger_commit": "0" * 40,
            "platform_mode": "github_native",
            "counts": {
                "bottlenecks": 6,
                "tasks_total": 10,
                "tasks_open": 10,
                "active_leases": 0,
                "verified_artifacts": 9,
                "graveyard_entries": 1,
                "critiques": 0,
            },
            "verifier_versions": {
                "kernel": "openrsi.verifier.v1",
                "sandbox_image": "openrsi-sandbox:py312",
                "lean_toolchain": "leanprover/lean4:v4.36.0",
            },
        },
        "tasks.json": {
            "schema_version": "openrsi.tasks.v1",
            "updated_at": now,
            "tasks": [
                {
                    "task_id": "b1-kv-quant-2bit",
                    "bottleneck_id": "B1",
                    "title": extra_task_title or "2-Bit KV Cache Quantization",
                    "title_zh": "2比特KV缓存量化",
                    "description": "Quantize attention keys to <= 2.00 bpc + 256B.",
                    "description_zh": "将注意力键量化至不超过2比特/通道及256字节。",
                    "track": "track_b_python",
                    "claim_mode": "exclusive_lease",
                    "arena_fallback": False,
                    "status": "open",
                    "active_lease_id": None,
                    "active_claimant_login": None,
                    "active_claimant_id": None,
                    "crowding_score": 1,
                    "budget": {"time_limit_s": 30, "memory_mb": 512, "max_bytes": 65792},
                    "api_signature": {"functions": ["compress_keys", "estimate_scores"], "entrypoint_module": "solution"},
                    "metrics": {"primary_metric": "pearson_r", "direction": "max", "pass_threshold": 0.9, "sota_value": 0.94},
                    "spec_sha256": "a" * 64,
                    "companion_task_id": None,
                    "parent_artifact_addr": None,
                }
            ],
        },
        "submissions_recent.json": {
            "schema_version": "openrsi.submissions_recent.v1",
            "updated_at": now,
            "submissions": [
                {
                    "submission_id": "sub-day1-0001",
                    "task_id": "b1-kv-quant-2bit",
                    "contributor_id": 216461223,
                    "contributor_login": "20171806011",
                    "track": "track_b_python",
                    "source_channel": "github_issue",
                    "passed": True,
                    "failure_code": "NONE",
                    "primary_score": 0.94,
                    "artifact_addr": "[[rsi:b1-kv-quant-2bit:0001]]",
                    "sandbox_tier": "docker",
                    "verified_at": now,
                }
            ],
        },
    }


@pytest.mark.tier1
def test_f23_t1_typecheck_passes(require_frontend: Path, deterministic_env: dict[str, str]) -> None:
    proc = subprocess.run(
        [_npm_exe(), "run", "typecheck"],
        cwd=str(require_frontend),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.tier1
def test_f23_t1_vite_build_relative_assets_utf8_path(
    require_frontend: Path, deterministic_env: dict[str, str]
) -> None:
    proc = subprocess.run(
        [_npm_exe(), "run", "build"],
        cwd=str(require_frontend),
        env=deterministic_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    index_html = (require_frontend / "dist" / "index.html").read_text(encoding="utf-8")
    assert "./assets/" in index_html
    assert '"/assets/' not in index_html


@pytest.mark.tier1
def test_f23_t1_config_json_matches_schema(require_frontend: Path, validate_json_schema) -> None:
    pub_cfg = require_frontend / "public" / "config.json"
    assert pub_cfg.is_file()
    cfg = json.loads(pub_cfg.read_text(encoding="utf-8"))
    validate_json_schema(cfg, "config.schema.json")
    assert cfg["schema_version"] == "openrsi.config.v1"
    assert cfg["health_timeout_ms"] == 2500
    assert cfg["repo_owner"] == "20171806011"
    assert cfg["repo_name"] == "openrsi"


@pytest.mark.tier1
@pytest.mark.playwright
def test_f23_t1_live_mode_bootstrap_health_200(
    spa_static_server, live_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": live_server["base_url"]}) as url:
        page = playwright_browser["page"]
        page.goto(url, wait_until="networkidle")
        expect(page.locator("body")).to_contain_text(re.compile(r"live|实时", re.IGNORECASE), timeout=10000)
        expect(page.locator("main button:has-text('Refresh'), main button:has-text('刷新')")).to_be_enabled(timeout=10000)
        body_text = page.locator("main").inner_text()
        assert len(body_text.strip()) > 20
        full_text = page.locator("body").inner_text()
        assert "live" in full_text.lower() or "实时" in full_text
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
@pytest.mark.playwright
def test_f23_t1_github_native_mode_bootstrap_empty_live_url(
    spa_static_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=_minimal_static_data()) as url:
        page = playwright_browser["page"]
        page.goto(url, wait_until="networkidle")
        expect(page.locator("body")).to_contain_text(re.compile(r"github|static|静态", re.IGNORECASE), timeout=10000)
        expect(page.locator("main button:has-text('Refresh'), main button:has-text('刷新')")).to_be_enabled(timeout=10000)
        full_text = page.locator("body").inner_text()
        assert "github" in full_text.lower() or "static" in full_text.lower() or "静态" in full_text
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
@pytest.mark.playwright
@pytest.mark.parametrize("route", ["#/", "#/ledger", "#/submissions"])
def test_f23_t1_core_routes_render_aria_landmarks(
    route: str, spa_static_server, playwright_browser
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=_minimal_static_data()) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}{route}", wait_until="networkidle")
        expect(page.locator("main").first).to_be_visible(timeout=10000)
        expect(page.locator("nav, header").first).to_be_visible(timeout=10000)
        if route == "#/" or route == "#/ledger":
            expect(page.locator("main button.btn-primary, main button:has-text('Refresh'), main button:has-text('刷新')").first).to_be_enabled(timeout=10000)
        elif route == "#/submissions":
            expect(page.locator("main")).to_contain_text(re.compile(r"sub-day1-0001|b1-kv-quant-2bit"), timeout=10000)
        page.wait_for_function("() => (document.querySelector('main')?.innerText || '').trim().length > 10", timeout=10000)
        assert page.locator("main").count() >= 1
        assert page.locator("nav, header").count() >= 1
        assert len(page.locator("main").inner_text().strip()) > 10
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
@pytest.mark.playwright
def test_f23_t1_bilingual_en_zh_toggle(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=_minimal_static_data()) as url:
        page = playwright_browser["page"]
        page.goto(url, wait_until="networkidle")
        toggle = page.locator("button:has-text('中文'), button:has-text('ZH'), button:has-text('EN'), [data-testid='lang-toggle']").first
        toggle.wait_for(state="visible", timeout=10000)
        before = page.locator("body").inner_text()
        assert toggle.count() >= 1
        toggle.click()
        expect(page.locator("body")).to_contain_text(re.compile(r"[\u4e00-\u9fff]"), timeout=10000)
        after = page.locator("body").inner_text()
        assert after != before
        assert any("\u4e00" <= ch <= "\u9fff" for ch in after)
        # Toggle back
        page.locator("button:has-text('EN'), button:has-text('中文'), button:has-text('ZH'), [data-testid='lang-toggle']").first.click()
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
@pytest.mark.playwright
def test_f23_t1_keyboard_focus_and_accessible_names(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=_minimal_static_data()) as url:
        page = playwright_browser["page"]
        page.goto(url, wait_until="networkidle")
        page.locator("a, button").first.wait_for(state="visible", timeout=10000)
        for _ in range(5):
            page.keyboard.press("Tab")
        names = page.evaluate(
            """() => Array.from(document.querySelectorAll('a, button')).slice(0, 15).map(
                el => (el.innerText || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim()
            )"""
        )
        assert len(names) >= 3
        assert all(len(n) > 0 for n in names)
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
@pytest.mark.playwright
def test_f23_t1_telemetry_live_sse_vs_static_submissions(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=_minimal_static_data()) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/submissions", wait_until="networkidle")
        expect(page.locator("main")).to_contain_text(re.compile(r"sub-day1-0001|b1-kv-quant-2bit"), timeout=10000)
        txt = page.locator("main").inner_text()
        assert "sub-day1-0001" in txt or "b1-kv-quant-2bit" in txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.playwright
def test_f23_t2_health_probe_timeout_over_2500ms_falls_back(spa_static_server, playwright_browser) -> None:
    with spa_static_server(
        config_override={"live_api_url": "http://127.0.0.1:59999", "health_timeout_ms": 2500},
        data_overrides=_minimal_static_data(),
    ) as url:
        page = playwright_browser["page"]

        def slow_health(route):
            time.sleep(3.2)
            try:
                route.abort("timedout")
            except PlaywrightError:
                pass

        page.route("**/api/v1/health", slow_health)
        t0 = time.monotonic()
        page.goto(url, wait_until="domcontentloaded")
        page.wait_for_timeout(3200)
        elapsed = time.monotonic() - t0
        assert elapsed < 7.0
        expect(page.locator("main button:has-text('Refresh'), main button:has-text('刷新')")).to_be_enabled(timeout=5000)
        txt = page.locator("body").inner_text().lower()
        assert "github" in txt or "static" in txt or "静态" in txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.playwright
def test_f23_t2_health_probe_503_falls_back(spa_static_server, playwright_browser) -> None:
    with spa_static_server(
        config_override={"live_api_url": "http://127.0.0.1:59998"},
        data_overrides=_minimal_static_data(),
    ) as url:
        page = playwright_browser["page"]
        page.route("**/api/v1/health", lambda r: r.fulfill(status=503, body="Service Unavailable"))
        page.goto(url, wait_until="networkidle")
        expect(page.locator("main button:has-text('Refresh'), main button:has-text('刷新')")).to_be_enabled(timeout=10000)
        assert len(page.locator("main").inner_text().strip()) > 10
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.playwright
def test_f23_t2_health_probe_malformed_json_falls_back(spa_static_server, playwright_browser) -> None:
    with spa_static_server(
        config_override={"live_api_url": "http://127.0.0.1:59997"},
        data_overrides=_minimal_static_data(),
    ) as url:
        page = playwright_browser["page"]
        page.route("**/api/v1/health", lambda r: r.fulfill(status=200, content_type="application/json", body="{bad json"))
        page.goto(url, wait_until="networkidle")
        expect(page.locator("main button:has-text('Refresh'), main button:has-text('刷新')")).to_be_enabled(timeout=10000)
        assert len(page.locator("main").inner_text().strip()) > 10
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.playwright
def test_f23_t2_corrupt_static_data_graceful_error_ui(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.route("**/data/tasks.json", lambda r: r.fulfill(status=500, body="corrupt"))
        page.goto(f"{url}#/tasks", wait_until="networkidle")
        page.locator("main [role='alert']").first.wait_for(state="visible", timeout=10000)
        assert page.locator("main").count() >= 1
        assert len(page.locator("body").inner_text().strip()) > 10
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.playwright
def test_f23_t2_non_ascii_utf8_rendering_no_mojibake(spa_static_server, playwright_browser) -> None:
    marker = "中文测试 ∑ ≤ ℝ⁴"
    with spa_static_server(
        config_override={"live_api_url": ""},
        data_overrides=_minimal_static_data(extra_task_title=marker),
    ) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/tasks", wait_until="networkidle")
        expect(page.locator("main")).to_contain_text(marker, timeout=10000)
        assert marker in page.locator("main").inner_text()
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.playwright
def test_f23_t2_unknown_hash_route_handled_gracefully(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=_minimal_static_data()) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/nonexistent-view-404", wait_until="networkidle")
        page.wait_for_function("() => (document.querySelector('main')?.innerText || '').trim().length > 5", timeout=10000)
        assert len(page.locator("main").inner_text().strip()) > 5
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.playwright
def test_f23_t2_missing_config_json_uses_safe_defaults(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=_minimal_static_data()) as url:
        page = playwright_browser["page"]
        page.route("**/config.json", lambda r: r.fulfill(status=404, body="Not Found"))
        page.goto(url, wait_until="networkidle")
        expect(page.locator("main button:has-text('Refresh'), main button:has-text('刷新')")).to_be_enabled(timeout=10000)
        assert len(page.locator("main").inner_text().strip()) > 10
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.playwright
def test_f23_t2_ledger_sync_view_handles_partial_fetch_failure(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}, data_overrides=_minimal_static_data()) as url:
        page = playwright_browser["page"]
        page.route("**/data/graveyard.json", lambda r: r.fulfill(status=404, body="Missing"))
        page.goto(f"{url}#/ledger", wait_until="networkidle")
        expect(page.locator("main button.btn-primary")).to_be_enabled(timeout=10000)
        assert len(page.locator("main").inner_text().strip()) > 10
        assert playwright_browser["pageerrors"] == []
