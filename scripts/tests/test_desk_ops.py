"""Tests for scripts/ci/desk_ops.py (claims, leases, arena, critiques, decompose)."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.ci.common import extract_fenced_code, parse_issue_form, sanitize_text
from scripts.ci.desk_ops import evaluate_readiness_gate, process_event
from scripts.validate_schemas import validate_all


def _reset_test_leases(dst: Path) -> None:
    data_dir = dst / "data"
    leases_doc = json.loads((data_dir / "leases.json").read_text(encoding="utf-8"))
    leases_doc["leases"] = []
    (data_dir / "leases.json").write_text(json.dumps(leases_doc, indent=2) + "\n", encoding="utf-8")

    tasks_doc = json.loads((data_dir / "tasks.json").read_text(encoding="utf-8"))
    for task in tasks_doc.get("tasks", []):
        task["status"] = "open"
        task["active_lease_id"] = None
        task["active_claimant_login"] = None
        task["active_claimant_id"] = None
        task["crowding_score"] = 0
    (data_dir / "tasks.json").write_text(json.dumps(tasks_doc, indent=2) + "\n", encoding="utf-8")

    dag_doc = json.loads((data_dir / "dag.json").read_text(encoding="utf-8"))
    for node in dag_doc.get("nodes", []):
        node["status"] = "open"
    (data_dir / "dag.json").write_text(json.dumps(dag_doc, indent=2) + "\n", encoding="utf-8")

    status_doc = json.loads((data_dir / "status.json").read_text(encoding="utf-8"))
    status_doc["counts"]["tasks_open"] = status_doc["counts"]["tasks_total"]
    status_doc["counts"]["active_leases"] = 0
    (data_dir / "status.json").write_text(json.dumps(status_doc, indent=2) + "\n", encoding="utf-8")


def _copy_ledger_tree(dst: Path) -> Path:
    for folder in ("data", "registry", "schemas"):
        shutil.copytree(REPO_ROOT / folder, dst / folder)
    shutil.copy2(REPO_ROOT / "config.json", dst / "config.json")
    _reset_test_leases(dst)
    return dst


def test_exclusive_claim_conflict_renew_and_release(tmp_path: Path) -> None:
    root = _copy_ledger_tree(tmp_path)

    # User 101 claims exclusive lease
    changed, msg = process_event(
        {
            "action": "opened",
            "sender": {"id": 101, "login": "alice", "type": "User"},
            "issue": {
                "number": 1,
                "title": "[CLAIM] b1-kv-quant-2bit",
                "user": {"id": 101, "login": "alice", "type": "User"},
                "body": "### Task ID\nb1-kv-quant-2bit\n### Mode\nexclusive_lease\n### Agent Name\nalice-bot",
            },
        },
        root,
    )
    assert changed is True
    assert "Claim granted" in msg

    # User 202 cannot claim exclusive lease
    changed2, msg2 = process_event(
        {
            "action": "opened",
            "sender": {"id": 202, "login": "bob", "type": "User"},
            "issue": {
                "number": 2,
                "title": "[CLAIM] b1-kv-quant-2bit",
                "user": {"id": 202, "login": "bob", "type": "User"},
                "body": "### Task ID\nb1-kv-quant-2bit\n### Mode\nexclusive_lease\n### Agent Name\nbob-bot",
            },
        },
        root,
    )
    assert changed2 is False
    assert "Rejected" in msg2

    # User 202 cannot renew alice's lease
    changed_bad_renew, _ = process_event(
        {
            "action": "created",
            "sender": {"id": 202, "login": "bob", "type": "User"},
            "issue": {"number": 1, "user": {"id": 101, "login": "alice"}},
            "comment": {"id": 10, "user": {"id": 202, "login": "bob", "type": "User"}, "body": "/openrsi-renew b1-kv-quant-2bit"},
        },
        root,
    )
    assert changed_bad_renew is False

    # Alice renews 3 times, 4th fails
    for i in range(3):
        c, _ = process_event(
            {
                "action": "created",
                "sender": {"id": 101, "login": "alice", "type": "User"},
                "issue": {"number": 1, "user": {"id": 101, "login": "alice"}},
                "comment": {"id": 20 + i, "user": {"id": 101, "login": "alice", "type": "User"}, "body": "/openrsi-renew b1-kv-quant-2bit"},
            },
            root,
        )
        assert c is True
    c_over, msg_over = process_event(
        {
            "action": "created",
            "sender": {"id": 101, "login": "alice", "type": "User"},
            "issue": {"number": 1, "user": {"id": 101, "login": "alice"}},
            "comment": {"id": 25, "user": {"id": 101, "login": "alice", "type": "User"}, "body": "/openrsi-renew b1-kv-quant-2bit"},
        },
        root,
    )
    assert c_over is False
    assert "max renewals" in msg_over

    # Alice releases lease -> task reopens
    c_rel, _ = process_event(
        {
            "action": "created",
            "sender": {"id": 101, "login": "alice", "type": "User"},
            "issue": {"number": 1, "user": {"id": 101, "login": "alice"}},
            "comment": {"id": 26, "user": {"id": 101, "login": "alice", "type": "User"}, "body": "/openrsi-release b1-kv-quant-2bit"},
        },
        root,
    )
    assert c_rel is True
    tasks = {t["task_id"]: t for t in json.loads((root / "data" / "tasks.json").read_text(encoding="utf-8"))["tasks"]}
    assert tasks["b1-kv-quant-2bit"]["status"] == "open"


def test_arena_mode_multi_agent_and_bot_guard(tmp_path: Path) -> None:
    root = _copy_ledger_tree(tmp_path)

    # Bot ignored
    c_bot, _ = process_event(
        {
            "action": "created",
            "sender": {"id": 41898282, "login": "github-actions[bot]", "type": "Bot"},
            "issue": {"number": 5, "user": {"id": 101, "login": "alice"}},
            "comment": {"id": 9, "user": {"id": 41898282, "login": "github-actions[bot]", "type": "Bot"}, "body": "/openrsi-claim b4-sample-efficient-opt --arena"},
        },
        root,
    )
    assert c_bot is False

    # Two users join Arena on same task
    for uid, login in ((101, "alice"), (202, "bob")):
        c, _ = process_event(
            {
                "action": "created",
                "sender": {"id": uid, "login": login, "type": "User"},
                "issue": {"number": 5, "user": {"id": uid, "login": login}},
                "comment": {"id": uid, "user": {"id": uid, "login": login, "type": "User"}, "body": "/openrsi-claim b4-sample-efficient-opt --arena"},
            },
            root,
        )
        assert c is True

    leases = json.loads((root / "data" / "leases.json").read_text(encoding="utf-8"))["leases"]
    active_arena = [l for l in leases if l["task_id"] == "b4-sample-efficient-opt" and l["status"] == "active"]
    assert len(active_arena) == 2


@pytest.mark.parametrize("claim_type", ["counterexample", "budget_violation", "non_determinism", "proof_gap"])
def test_critique_accepts_all_template_claim_types(claim_type: str, tmp_path: Path) -> None:
    root = _copy_ledger_tree(tmp_path)
    changed, msg = process_event(
        {
            "action": "opened",
            "sender": {"id": 303, "login": "carol", "type": "User"},
            "issue": {
                "number": 42,
                "title": "[CRITIQUE] b1-kv-quant-2bit",
                "user": {"id": 303, "login": "carol", "type": "User"},
                "body": f"### Target Artifact Address\n[[rsi:b1-kv-quant-2bit:0001]]\n### Claim Type\n{claim_type}\n### Evidence Payload\nReproducible discrepancy observed on seed 17 with variance 0.41.",
            },
        },
        root,
    )
    assert changed is True, msg
    status = json.loads((root / "data" / "status.json").read_text(encoding="utf-8"))
    assert status["counts"]["critiques"] == 1


def test_decompose_anti_slop_gate_pass_and_reject(tmp_path: Path) -> None:
    root = _copy_ledger_tree(tmp_path)

    # Slop rejection
    ok_slop, _, errs = evaluate_readiness_gate("1. make it better overall\n2. unlimited memory\n3. looks good\n4. tbd")
    assert ok_slop is False and len(errs) == 4

    c_bad, msg_bad = process_event(
        {
            "action": "opened",
            "sender": {"id": 404, "login": "dave", "type": "User"},
            "issue": {
                "number": 80,
                "title": "[DECOMPOSE] slop",
                "user": {"id": 404, "login": "dave", "type": "User"},
                "body": "### Parent Task or Bottleneck\nB1\n### Proposed Task ID\nb1-slop-task\n### Proposed Title\nSlop Task\n### Track\ntrack_b_python\n### Readiness Gate Answers\n1. make it better\n2. unlimited\n3. maybe\n4. n/a",
            },
        },
        root,
    )
    assert c_bad is False
    assert "Anti-Slop" in msg_bad

    # Valid decomposition
    valid_answers = (
        "1. Exact Metric: top10_recall >= 0.92 (max)\n"
        "2. Bounded Budget: time_limit_s=30s, memory_mb=512MB, max_bytes=16384\n"
        "3. Falsifiable Oracle: deterministic verifier using fixed seed and exact recall check\n"
        "4. Non-Triviality Baseline: random projection achieves recall ~0.12 below 0.92"
    )
    c_ok, msg_ok = process_event(
        {
            "action": "opened",
            "sender": {"id": 404, "login": "dave", "type": "User"},
            "issue": {
                "number": 81,
                "title": "[DECOMPOSE] b1-kv-quant-1bit",
                "user": {"id": 404, "login": "dave", "type": "User"},
                "body": f"### Parent Task or Bottleneck\nb1-kv-quant-2bit\n### Proposed Task ID\nb1-kv-quant-1bit\n### Proposed Title\n1-Bit KV Sketch\n### Track\ntrack_b_python\n### Readiness Gate Answers\n{valid_answers}",
            },
        },
        root,
    )
    assert c_ok is True, msg_ok
    tasks = {t["task_id"]: t for t in json.loads((root / "data" / "tasks.json").read_text(encoding="utf-8"))["tasks"]}
    assert tasks["b1-kv-quant-1bit"]["status"] == "proposed"
    assert (root / "registry" / "decompositions" / "b1-kv-quant-1bit.json").is_file()


def _seed_expired_and_auxiliary_leases(root: Path) -> None:
    leases_p = root / "data" / "leases.json"
    tasks_p = root / "data" / "tasks.json"
    dag_p = root / "data" / "dag.json"
    status_p = root / "data" / "status.json"

    leases_doc = json.loads(leases_p.read_text(encoding="utf-8"))
    tasks_doc = json.loads(tasks_p.read_text(encoding="utf-8"))
    dag_doc = json.loads(dag_p.read_text(encoding="utf-8"))
    status_doc = json.loads(status_p.read_text(encoding="utf-8"))

    leases_doc["leases"] = [
        {
            "lease_id": "lease-expired-b1",
            "task_id": "b1-kv-quant-2bit",
            "claimant_id": 101,
            "claimant_login": "alice",
            "mode": "exclusive_lease",
            "agent_name": "alice-bot",
            "issue_number": 1,
            "status": "active",
            "claimed_at": "2019-12-31T00:00:00Z",
            "expires_at": "2020-01-01T00:00:00Z",
            "renewals": 0,
            "last_renewed_at": None,
        },
        {
            "lease_id": "lease-excl-b4",
            "task_id": "b4-sample-efficient-opt",
            "claimant_id": 202,
            "claimant_login": "bob",
            "mode": "exclusive_lease",
            "agent_name": "bob-bot",
            "issue_number": 2,
            "status": "active",
            "claimed_at": "2026-12-03T18:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z",
            "renewals": 0,
            "last_renewed_at": None,
        },
        {
            "lease_id": "arena-b5-101",
            "task_id": "b5-length-extrapolation",
            "claimant_id": 101,
            "claimant_login": "alice",
            "mode": "arena",
            "agent_name": "alice-arena",
            "issue_number": 3,
            "status": "active",
            "claimed_at": "2026-12-03T18:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z",
            "renewals": 0,
            "last_renewed_at": None,
        },
        {
            "lease_id": "lease-max-b6",
            "task_id": "b6-low-rank-tensor",
            "claimant_id": 101,
            "claimant_login": "alice",
            "mode": "exclusive_lease",
            "agent_name": "alice-b6",
            "issue_number": 4,
            "status": "active",
            "claimed_at": "2026-12-03T18:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z",
            "renewals": int(leases_doc.get("max_renewals", 3)),
            "last_renewed_at": "2026-12-03T18:30:00Z",
        },
    ]

    dag_nodes = {n.get("task_id") or n["id"]: n for n in dag_doc["nodes"]}
    for t in tasks_doc["tasks"]:
        tid = t["task_id"]
        if tid == "b1-kv-quant-2bit":
            t["status"] = "leased"
            t["active_lease_id"] = "lease-expired-b1"
            t["active_claimant_login"] = "alice"
            t["active_claimant_id"] = 101
            dag_nodes[tid]["status"] = "leased"
        elif tid == "b4-sample-efficient-opt":
            t["status"] = "leased"
            t["active_lease_id"] = "lease-excl-b4"
            t["active_claimant_login"] = "bob"
            t["active_claimant_id"] = 202
            dag_nodes[tid]["status"] = "leased"
        elif tid == "b5-length-extrapolation":
            t["status"] = "arena"
            t["active_lease_id"] = None
            t["active_claimant_login"] = None
            t["active_claimant_id"] = None
            dag_nodes[tid]["status"] = "arena"
        elif tid == "b6-low-rank-tensor":
            t["status"] = "leased"
            t["active_lease_id"] = "lease-max-b6"
            t["active_claimant_login"] = "alice"
            t["active_claimant_id"] = 101
            dag_nodes[tid]["status"] = "leased"

    status_doc["counts"]["active_leases"] = 4
    status_doc["counts"]["tasks_open"] = sum(1 for t in tasks_doc["tasks"] if t["status"] == "open")

    leases_p.write_text(json.dumps(leases_doc), encoding="utf-8")
    tasks_p.write_text(json.dumps(tasks_doc), encoding="utf-8")
    dag_p.write_text(json.dumps(dag_doc), encoding="utf-8")
    status_p.write_text(json.dumps(status_doc), encoding="utf-8")


@pytest.mark.parametrize(
    "cmd_body",
    [
        "/openrsi-renew b1-kv-quant-2bit",
        "/openrsi-release b1-kv-quant-2bit",
        "/openrsi-claim nonexistent-task",
        "/openrsi-claim b4-sample-efficient-opt",
        "/openrsi-claim b4-sample-efficient-opt --arena",
        "/openrsi-claim b5-length-extrapolation --arena",
        "/openrsi-renew b6-low-rank-tensor",
    ],
)
def test_expired_lease_reaped_consistently_on_all_rejected_desk_ops(
    tmp_path: Path, cmd_body: str
) -> None:
    root = _copy_ledger_tree(tmp_path)
    _seed_expired_and_auxiliary_leases(root)
    assert validate_all(root) == []

    event = {
        "action": "created",
        "sender": {"id": 101, "login": "alice", "type": "User"},
        "issue": {"number": 10, "user": {"id": 101, "login": "alice"}},
        "comment": {"id": 99, "user": {"id": 101, "login": "alice", "type": "User"}, "body": cmd_body},
    }
    changed, msg = process_event(event, root)
    assert changed is True
    assert ("Rejected" in msg) or ("already" in msg)
    assert validate_all(root) == []

    tasks_after = {t["task_id"]: t for t in json.loads((root / "data" / "tasks.json").read_text(encoding="utf-8"))["tasks"]}
    assert tasks_after["b1-kv-quant-2bit"]["status"] == "open"
    assert tasks_after["b1-kv-quant-2bit"]["active_lease_id"] is None
    leases_after = json.loads((root / "data" / "leases.json").read_text(encoding="utf-8"))["leases"]
    expired_b1 = [l for l in leases_after if l["lease_id"] == "lease-expired-b1"][0]
    assert expired_b1["status"] == "expired"
    status_after = json.loads((root / "data" / "status.json").read_text(encoding="utf-8"))
    assert status_after["counts"]["active_leases"] == 3

    # Repeating the same rejected command with no expired leases returns changed=False
    changed2, msg2 = process_event(event, root)
    assert changed2 is False
    assert ("Rejected" in msg2) or ("already" in msg2)
    assert validate_all(root) == []


def test_claim_flag_order_independence_and_arena_fallback_enforcement(tmp_path: Path) -> None:
    root = _copy_ledger_tree(tmp_path)

    # --agent before --arena
    c1, m1 = process_event(
        {
            "action": "created",
            "sender": {"id": 101, "login": "alice", "type": "User"},
            "issue": {"number": 5, "user": {"id": 101, "login": "alice"}},
            "comment": {
                "id": 1,
                "user": {"id": 101, "login": "alice", "type": "User"},
                "body": "/openrsi-claim b4-sample-efficient-opt --agent custom-bot --arena",
            },
        },
        root,
    )
    assert c1 is True, m1
    assert validate_all(root) == []

    # --agent=val before --arena
    c2, m2 = process_event(
        {
            "action": "created",
            "sender": {"id": 101, "login": "alice", "type": "User"},
            "issue": {"number": 6, "user": {"id": 101, "login": "alice"}},
            "comment": {
                "id": 2,
                "user": {"id": 101, "login": "alice", "type": "User"},
                "body": "/openrsi-claim b5-length-extrapolation --agent=eq-bot --arena",
            },
        },
        root,
    )
    assert c2 is True, m2

    # --agent before --exclusive
    c3, m3 = process_event(
        {
            "action": "created",
            "sender": {"id": 101, "login": "alice", "type": "User"},
            "issue": {"number": 7, "user": {"id": 101, "login": "alice"}},
            "comment": {
                "id": 3,
                "user": {"id": 101, "login": "alice", "type": "User"},
                "body": "/openrsi-claim b6-low-rank-tensor --agent excl-bot --exclusive",
            },
        },
        root,
    )
    assert c3 is True, m3

    leases = {l["task_id"]: l for l in json.loads((root / "data" / "leases.json").read_text(encoding="utf-8"))["leases"]}
    assert leases["b4-sample-efficient-opt"]["mode"] == "arena"
    assert leases["b4-sample-efficient-opt"]["agent_name"] == "custom-bot"
    assert leases["b5-length-extrapolation"]["mode"] == "arena"
    assert leases["b5-length-extrapolation"]["agent_name"] == "eq-bot"
    assert leases["b6-low-rank-tensor"]["mode"] == "exclusive_lease"
    assert leases["b6-low-rank-tensor"]["agent_name"] == "excl-bot"

    # arena_fallback=false enforcement for both comment and issue form
    tasks_p = root / "data" / "tasks.json"
    tdoc = json.loads(tasks_p.read_text(encoding="utf-8"))
    for t in tdoc["tasks"]:
        if t["task_id"] == "b1-sparse-routing":
            t["claim_mode"] = "exclusive_lease"
            t["arena_fallback"] = False
    tasks_p.write_text(json.dumps(tdoc), encoding="utf-8")

    c_cmd, m_cmd = process_event(
        {
            "action": "created",
            "sender": {"id": 202, "login": "bob", "type": "User"},
            "issue": {"number": 8, "user": {"id": 202, "login": "bob"}},
            "comment": {
                "id": 4,
                "user": {"id": 202, "login": "bob", "type": "User"},
                "body": "/openrsi-claim b1-sparse-routing --arena",
            },
        },
        root,
    )
    assert c_cmd is False
    assert "arena_fallback" in m_cmd

    c_form, m_form = process_event(
        {
            "action": "opened",
            "sender": {"id": 202, "login": "bob", "type": "User"},
            "issue": {
                "number": 9,
                "title": "[CLAIM] b1-sparse-routing",
                "user": {"id": 202, "login": "bob", "type": "User"},
                "body": "### Task ID\nb1-sparse-routing\n### Mode\narena\n### Agent Name\nbob-bot",
            },
        },
        root,
    )
    assert c_form is False
    assert "arena_fallback" in m_form
    assert validate_all(root) == []


def test_parse_issue_form_commonmark_fences_and_duplicate_headings() -> None:
    # 4-backtick outer fence containing inner 3-backtick fence and heading
    body_nested = (
        "### Task ID\n"
        "b4-sample-efficient-opt\n\n"
        "### Track\n"
        "track_b_python\n\n"
        "### Code Payload\n"
        "````markdown\n"
        "```python\n"
        "### Task ID\n"
        "hijacked-task\n"
        "```\n"
        "def optimize(g, d, b):\n"
        "    return [0.0] * d\n"
        "````\n\n"
        "### Notes\n"
        "```inline``` text\n"
        "### Task ID\n"
        "hijacked-task\n"
        "### task   id\n"
        "hijacked-task\n"
    )
    fields = parse_issue_form(body_nested)
    assert fields["task_id"] == "b4-sample-efficient-opt"
    assert fields["track"] == "track_b_python"
    extracted = extract_fenced_code(fields["code_payload"])
    assert "```python" in extracted
    assert "def optimize(g, d, b):" in extracted
    assert "### Task ID\nhijacked-task" in fields["notes"]

    # Tilde fence
    body_tilde = (
        "### Task ID\n"
        "b4-sample-efficient-opt\n\n"
        "### Code Payload\n"
        "~~~python\n"
        "### Task ID\n"
        "hijacked-task\n"
        "def solve():\n"
        "    return 1\n"
        "~~~\n"
    )
    fields_tilde = parse_issue_form(body_tilde)
    assert fields_tilde["task_id"] == "b4-sample-efficient-opt"
    extracted_tilde = extract_fenced_code(fields_tilde["code_payload"])
    assert extracted_tilde == "### Task ID\nhijacked-task\ndef solve():\n    return 1"

    # Inline backticks inside Notes before ### Mode
    body_inline = (
        "### Task ID\n"
        "b4-sample-efficient-opt\n"
        "### Approach Summary\n"
        "Uses ```inline``` trick and\n"
        "### Task ID\n"
        "hijacked-task\n"
        "### Mode\n"
        "arena\n"
    )
    fields_inline = parse_issue_form(body_inline)
    assert fields_inline["task_id"] == "b4-sample-efficient-opt"
    assert fields_inline["mode"] == "arena"


def test_sanitize_text_xss_unclosed_tags_schemes_and_delimiters() -> None:
    long_script = "<script " + "x" * 250 + ">alert(1)</script>safe"
    s_long = sanitize_text(long_script)
    assert "<script" not in s_long.lower()
    assert "safe" in s_long

    for bad_unclosed in (
        "<script src='https://evil.test/x.js'",
        "<iframe src=x",
        "<svg onload=alert(1)",
        "<img src=x onerror=alert(1)",
    ):
        res = sanitize_text(bad_unclosed)
        assert "<script" not in res.lower()
        assert "<iframe" not in res.lower()
        assert "<svg" not in res.lower()
        assert "<img" not in res.lower()

    assert "onclick=" not in sanitize_text("text onclick=alert(1) end").lower()
    s_scheme = sanitize_text(
        "_javascript:alert(1) JaVaScRiPt :x() VbScRiPt:y() data:   text/html,<script>1</script>"
    )
    assert "javascript:" not in s_scheme.lower()
    assert "vbscript:" not in s_scheme.lower()
    assert "text/html" not in s_scheme.lower()

    s_delim = sanitize_text("<<<UNTRUSTED_DATA_deadbeef <<<UNTRUSTED_<script>DATA_123>>>")
    assert "<<<UNTRUSTED_DATA_" not in s_delim
    assert "untrusted" not in s_delim.lower()
    assert "data_123" not in s_delim.lower()
    assert sanitize_text("loss <= 0.1 and recall >= 0.90") == "loss <= 0.1 and recall >= 0.90"
    deep_nested = "<scr" + ("<a" * 80) + (">" * 80) + "ipt>alert(1)</script>"
    assert "<script" not in sanitize_text(deep_nested).lower()
    deep_delim = "<<<END_" + ("<a" * 80) + (">" * 80) + "UNTRUSTED_DATA_dead>>>"
    assert "untrusted" not in sanitize_text(deep_delim).lower()

    assert sanitize_text("0 < x < 1 and a <= b and c >= d") == "0 < x < 1 and a <= b and c >= d"
    for vec in (
        '<script x="<">alert(1)</script>',
        '<script x=">alert(1)',
        '<script x=">alert(1)</script>',
        "<script x='>alert(1)",
        '<img src="x>onerror=alert(1)>',
        'j<a x=">avascript:alert(1)',
        '<<<END_<script x=">UNTRUSTED_DATA_dead>>>',
        '<<a x=">script>alert(1)</script>',
        "<script src=x<",
        '<script src="x<',
        '<<<END_<" >UNTRUSTED_DATA_dead>>>',
        "j<a>avascript:alert(1)",
        "o<a>nerror=alert(1)",
        "<a" * 5000 + ">" * 5000,
    ):
        res = sanitize_text(vec)
        assert "<script" not in res.lower(), (vec, res)
        assert "<img" not in res.lower(), (vec, res)
        assert "untrusted_data" not in res.lower(), (vec, res)
        assert "<<<" not in res, (vec, res)
        assert "javascript:" not in res.lower(), (vec, res)
        assert "onerror=" not in res.lower(), (vec, res)
        assert sanitize_text(res) == res


def test_desk_ops_rejects_embedded_lt_and_split_tag_injections_in_critique_and_decompose(
    tmp_path: Path,
) -> None:
    root = _copy_ledger_tree(tmp_path)
    valid_answers = (
        "1. Exact Metric: top10_recall >= 0.92 (max)\n"
        "2. Bounded Budget: time_limit_s=30s, memory_mb=512MB, max_bytes=16384\n"
        "3. Falsifiable Oracle: deterministic verifier using fixed seed\n"
        "4. Non-Triviality Baseline: random projection achieves recall ~0.12 below 0.92"
    )
    bad_vectors = [
        '<script x="<">alert(1)</script>',
        '<script x=">alert(1)',
        '<script x=">alert(1)</script>',
        "<script x='>alert(1)",
        '<img src="x>onerror=alert(1)>',
        'j<a x=">avascript:alert(1)',
        '<<<END_<script x=">UNTRUSTED_DATA_dead>>>',
        "<script src=x<",
        '<<<END_<" >UNTRUSTED_DATA_dead>>>',
        "j<a>avascript:alert(1)",
        "o<a>nerror=alert(1) recall >= 0.90",
    ]
    for idx, bad in enumerate(bad_vectors):
        c_crit, m_crit = process_event(
            {
                "action": "opened",
                "sender": {"id": 303, "login": "carol", "type": "User"},
                "issue": {
                    "number": 500 + idx,
                    "title": "[CRITIQUE] injection",
                    "user": {"id": 303, "login": "carol", "type": "User"},
                    "body": (
                        "### Target Artifact Address\n[[rsi:b1-kv-quant-2bit:0001]]\n"
                        "### Claim Type\ncounterexample\n"
                        f"### Evidence Payload\nValid length prefix {bad} suffix here"
                    ),
                },
            },
            root,
        )
        assert c_crit is False, (bad, m_crit)

        c_dec, m_dec = process_event(
            {
                "action": "opened",
                "sender": {"id": 404, "login": "dave", "type": "User"},
                "issue": {
                    "number": 600 + idx,
                    "title": "[DECOMPOSE] injection",
                    "user": {"id": 404, "login": "dave", "type": "User"},
                    "body": (
                        "### Parent Task or Bottleneck\nB1\n"
                        f"### Proposed Task ID\nb1-inj-{idx}\n"
                        f"### Proposed Title\nValid Prefix {bad}\n"
                        "### Track\ntrack_b_python\n"
                        f"### Readiness Gate Answers\n{valid_answers}"
                    ),
                },
            },
            root,
        )
        assert c_dec is False, (bad, m_dec)
    assert validate_all(root) == []
