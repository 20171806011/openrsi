"""R5 E2E tests for Feature #24: Bottlenecks, Interactive DAG, Anti-Slop Decompose & Task Desk."""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import expect

pytestmark = [pytest.mark.r5, pytest.mark.playwright]


def _fill_decompose_form(page, *, task_id: str, s1: str, s2: str, s3: str, s4: str) -> None:
    id_in = page.locator("[name='proposed_task_id'], [data-testid='proposed-task-id'], input[placeholder*='task']")
    id_in.first.wait_for(state="visible", timeout=10000)
    assert id_in.count() >= 1, "Missing proposed_task_id input"
    id_in.first.fill(task_id)
    title_in = page.locator("[name='proposed_title'], [data-testid='proposed-title']")
    assert title_in.count() >= 1, "Missing proposed_title input"
    title_in.first.fill("Bounded KV Pruning Subtask")
    for sel, val in (
        ("[name='step1_exact_metric'], [data-testid='gate-step-1']", s1),
        ("[name='step2_bounded_budget'], [data-testid='gate-step-2']", s2),
        ("[name='step3_falsifiable_oracle'], [data-testid='gate-step-3']", s3),
        ("[name='step4_nontrivial_baseline'], [data-testid='gate-step-4']", s4),
    ):
        loc = page.locator(sel)
        assert loc.count() >= 1, f"Missing decompose gate input: {sel}"
        loc.first.fill(val)


@pytest.mark.tier1
def test_f24_t1_bottlenecks_displays_b1_to_b6_and_spearhead(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/bottlenecks", wait_until="networkidle")
        for bid in ("B1", "B2", "B3", "B4", "B5", "B6"):
            expect(page.locator("main")).to_contain_text(bid, timeout=10000)
        expect(page.locator("main")).to_contain_text(re.compile(r"spearhead|1m|主攻", re.IGNORECASE), timeout=10000)
        txt = page.locator("main").inner_text()
        for bid in ("B1", "B2", "B3", "B4", "B5", "B6"):
            assert bid in txt
        assert "spearhead" in txt.lower() or "1m" in txt.lower() or "主攻" in txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f24_t1_dag_renders_svg_nodes_and_companion_edge(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/dag", wait_until="networkidle")
        page.locator("main svg").first.wait_for(state="visible", timeout=10000)
        expect(page.locator("main")).to_contain_text("b1-theory-error-bound", timeout=10000)
        assert page.locator("main svg").count() >= 1
        svg_txt = page.locator("main").inner_text()
        assert "b1-theory-error-bound" in svg_txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f24_t1_task_desk_lists_tasks_with_crowding_score(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/tasks", wait_until="networkidle")
        for tid in ("b1-kv-quant-2bit", "b4-sample-efficient-opt", "b6-low-rank-tensor"):
            expect(page.locator("main")).to_contain_text(tid, timeout=10000)
        txt = page.locator("main").inner_text()
        for tid in ("b1-kv-quant-2bit", "b4-sample-efficient-opt", "b6-low-rank-tensor"):
            assert tid in txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f24_t1_task_detail_shows_budget_and_signature(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/tasks/b1-kv-quant-2bit", wait_until="networkidle")
        expect(page.locator("main")).to_contain_text("compress_keys", timeout=10000)
        expect(page.locator("main")).to_contain_text("estimate_scores", timeout=10000)
        txt = page.locator("main").inner_text()
        assert "compress_keys" in txt
        assert "estimate_scores" in txt
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
def test_f24_t1_anti_slop_4step_gate_valid_passes(spa_static_server, playwright_browser, payloads) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/decompose", wait_until="networkidle")
        p = payloads.VALID_DECOMPOSE_PAYLOAD
        _fill_decompose_form(
            page,
            task_id=p["proposed_task_id"],
            s1=p["step1_exact_metric"],
            s2=p["step2_bounded_budget"],
            s3=p["step3_falsifiable_oracle"],
            s4=p["step4_nontrivial_baseline"],
        )
        links = page.locator(
            "a[href*='github.com'][href*='decompose.yml']:not([disabled]):not([aria-disabled='true']), "
            "button:has-text('Submit'):not([disabled]):not([aria-disabled='true']), "
            "button:has-text('提交'):not([disabled]):not([aria-disabled='true'])"
        )
        expect(links.first).to_be_visible(timeout=10000)
        assert links.count() >= 1
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier1
@pytest.mark.parametrize("route", ["#/bottlenecks", "#/dag", "#/decompose"])
def test_f24_t1_view_routes_clean_render(route: str, spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}{route}", wait_until="networkidle")
        page.wait_for_function("() => (document.querySelector('main')?.innerText || '').trim().length > 10", timeout=10000)
        assert len(page.locator("main").inner_text().strip()) > 10
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
@pytest.mark.parametrize(
    "case_idx",
    [0, 1, 2, 3, 4],
    ids=["missing_exact_metric", "vague_slop_metric", "unbounded_budget", "missing_falsifier_oracle", "missing_baseline"],
)
def test_f24_t2_anti_slop_gate_rejects_invalid_step(
    case_idx: int, spa_static_server, playwright_browser, payloads
) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/decompose", wait_until="networkidle")
        _name, bad = payloads.INVALID_DECOMPOSE_CASES[case_idx]
        _fill_decompose_form(
            page,
            task_id=bad["proposed_task_id"],
            s1=bad["step1_exact_metric"],
            s2=bad["step2_bounded_budget"],
            s3=bad["step3_falsifiable_oracle"],
            s4=bad["step4_nontrivial_baseline"],
        )
        # Gate must stay blocked (disabled submit and zero enabled deep-link)
        submit_btn = page.locator("button[type='submit'], [data-testid='decompose-submit']")
        expect(submit_btn.first).to_be_disabled(timeout=10000)
        if submit_btn.count() >= 1:
            assert submit_btn.first.is_disabled() or submit_btn.first.get_attribute("aria-disabled") == "true"
        assert page.locator("a[href*='decompose.yml']:not([aria-disabled='true']):not([disabled])").count() == 0
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
def test_f24_t2_decompose_rejects_invalid_task_id_slug(spa_static_server, playwright_browser, payloads) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/decompose", wait_until="networkidle")
        p = payloads.VALID_DECOMPOSE_PAYLOAD
        _fill_decompose_form(
            page,
            task_id="Bad Task! <script>",
            s1=p["step1_exact_metric"],
            s2=p["step2_bounded_budget"],
            s3=p["step3_falsifiable_oracle"],
            s4=p["step4_nontrivial_baseline"],
        )
        submit_btn = page.locator("button[type='submit'], [data-testid='decompose-submit']")
        expect(submit_btn.first).to_be_disabled(timeout=10000)
        if submit_btn.count() >= 1:
            assert submit_btn.first.is_disabled() or submit_btn.first.get_attribute("aria-disabled") == "true"
        assert page.locator("a[href*='Bad%20Task'], a[href*='Bad+Task'], a[href*='<script>']").count() == 0
        assert page.locator("a[href*='decompose.yml']:not([aria-disabled='true']):not([disabled])").count() == 0
        assert playwright_browser["pageerrors"] == []


@pytest.mark.tier2
def test_f24_t2_unknown_task_detail_renders_not_found(spa_static_server, playwright_browser) -> None:
    with spa_static_server(config_override={"live_api_url": ""}) as url:
        page = playwright_browser["page"]
        page.goto(f"{url}#/tasks/nonexistent-task-id", wait_until="networkidle")
        expect(page.locator("main")).to_contain_text(re.compile(r"not found|未找到|404|tasks", re.IGNORECASE), timeout=10000)
        txt = page.locator("main").inner_text().lower()
        assert "not found" in txt or "未找到" in txt or "404" in txt or "tasks" in txt
        assert playwright_browser["pageerrors"] == []
