"""OpenRSI IssueOps Desk Operations handler.

Handles:
- [CLAIM] / /openrsi-claim <task_id> [--arena]
- /openrsi-renew <task_id>
- /openrsi-release <task_id>
- [CRITIQUE] Track C falsification challenges
- [DECOMPOSE] 4-Step Anti-Slop Readiness Gate task decomposition
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

_ROOT_FOR_IMPORT = str(Path(__file__).resolve().parent.parent.parent)
if _ROOT_FOR_IMPORT not in sys.path:
    sys.path.insert(0, _ROOT_FOR_IMPORT)

from scripts.ci.common import (
    _strip_tags_and_delimiters,
    canonical_sha256,
    extract_actor,
    get_git_short_sha,
    get_repo_root,
    git_commit_and_push_with_retry,
    load_github_event,
    parse_iso_utc,
    parse_issue_form,
    post_issue_comment,
    read_json,
    recompute_status_doc,
    sanitize_text,
    utc_now,
    utc_now_iso,
    validate_ledger_snapshot,
    write_github_output,
    write_json_atomic,
)

_CLAIM_HEAD_RE = re.compile(r"^/openrsi-claim\s+([a-z0-9-]+)(?:$|\s+(.*)$)")
_AGENT_VAL_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_RENEW_CMD_RE = re.compile(r"^/openrsi-renew\s+([a-z0-9-]+)\b")
_RELEASE_CMD_RE = re.compile(r"^/openrsi-release\s+([a-z0-9-]+)\b")


def _parse_claim_command(line: str) -> tuple[str, str, str] | None:
    m = _CLAIM_HEAD_RE.match(line)
    if not m:
        return None
    task_id = m.group(1)
    rest = (m.group(2) or "").strip()
    mode = "exclusive_lease"
    agent = "issueops-cli"
    tokens = rest.split()
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in {"--arena", "-arena"}:
            mode = "arena"
        elif tok in {"--exclusive", "-exclusive"}:
            mode = "exclusive_lease"
        elif tok == "--agent" and idx + 1 < len(tokens):
            cand = tokens[idx + 1]
            if _AGENT_VAL_RE.match(cand):
                agent = cand
            idx += 1
        elif tok.startswith("--agent="):
            cand = tok.split("=", 1)[1]
            if _AGENT_VAL_RE.match(cand):
                agent = cand
        idx += 1
    return task_id, mode, agent
_TASK_SLUG_RE = re.compile(r"^[a-z0-9-]{3,64}$")
_ADDR_RE = re.compile(r"^\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]$")

_VALID_CLAIM_TYPES = {
    "counterexample",
    "budget_violation",
    "non_determinism",
    "proof_gap",
    "falsification",
    "theoretical_flaw",
    "reproduction",
}

_SLOP_PHRASES = (
    "smarter",
    "better overall",
    "improve quality",
    "make it better",
    "general improvement",
    "tbd",
    "to be determined",
)
_UNBOUNDED_PHRASES = ("unlimited", "infinite", "unbounded", "no limit", "as much as needed")
_METRIC_HINT_RE = re.compile(
    r"(>=|<=|==|>|<|%|\d+(?:\.\d+)?|recall|accuracy|variance|rank|pearson|cosine|gap|kl|rmse|lean|proof)",
    re.IGNORECASE,
)
_BUDGET_UNIT_RE = re.compile(
    r"\d+(?:\.\d+)?\s*(?:mb|gb|kb|bytes|b|s|sec|ms|calls|steps|iters|k|rank|%)|\b(?:time_limit_s|memory_mb|max_bytes|max_calls|max_steps|max_k|max_rank)\b",
    re.IGNORECASE,
)
_ORACLE_HINT_RE = re.compile(
    r"(oracle|verifier|deterministic|exact|rational|lean|seed|check|test|counterexample|replay|audit)",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"\[(?:DELIM_STRIPPED|STRIPPED_MARKER|DELIM_PREFIX_STRIPPED|REDACTED_PATH|HOST_PATH)\]_?"
    r"|<(?:redacted-path|host-path|host_path)>"
    r"|blocked-handler=|blocked-scheme:|blocked-data-html",
    re.IGNORECASE,
)
_ACTIVE_INJECTION_RE = re.compile(
    r"<\s*/?\s*(?:script|iframe|svg|img|object|embed|style|link|meta|base|form)\b"
    r"|\bon\w+\s*="
    r"|(?:javascript|vbscript)\s*:"
    r"|data\s*:\s*(?:text/html|text/javascript|application/xhtml\+xml)",
    re.IGNORECASE,
)
_UNTRUSTED_MARKER_RE = re.compile(r"<<<|>>>|UNTRUSTED\s*_\s*DATA", re.IGNORECASE)


def _has_unsafe_injection(raw: str, sanitized: str) -> bool:
    stripped_only = _strip_tags_and_delimiters(raw)
    return bool(
        _ACTIVE_INJECTION_RE.search(raw)
        or _ACTIVE_INJECTION_RE.search(stripped_only)
        or _ACTIVE_INJECTION_RE.search(sanitized)
        or _UNTRUSTED_MARKER_RE.search(raw)
        or _UNTRUSTED_MARKER_RE.search(stripped_only)
        or _UNTRUSTED_MARKER_RE.search(sanitized)
    )


def _strip_placeholders(text: str) -> str:
    return re.sub(r"\s+", " ", _PLACEHOLDER_RE.sub("", text)).strip()


def _expire_stale_leases(
    leases_doc: dict[str, Any],
    tasks_doc: dict[str, Any],
    dag_doc: dict[str, Any],
    now_dt: Any,
) -> bool:
    changed = False
    for lease in leases_doc["leases"]:
        if lease.get("status") == "active" and parse_iso_utc(lease["expires_at"]) <= now_dt:
            lease["status"] = "expired"
            changed = True

    active_by_task: dict[str, list[dict[str, Any]]] = {}
    for lease in leases_doc["leases"]:
        if lease.get("status") == "active":
            active_by_task.setdefault(lease["task_id"], []).append(lease)

    dag_nodes = {n.get("task_id") or n["id"]: n for n in dag_doc["nodes"]}
    for task in tasks_doc["tasks"]:
        tid = task["task_id"]
        if task.get("status") in {"leased", "arena"} and not active_by_task.get(tid):
            task["status"] = "open"
            task["active_lease_id"] = None
            task["active_claimant_login"] = None
            task["active_claimant_id"] = None
            if tid in dag_nodes:
                dag_nodes[tid]["status"] = "open"
            changed = True
    return changed


def _persist_ledger_state(
    root: Path,
    leases_doc: dict[str, Any],
    tasks_doc: dict[str, Any],
    dag_doc: dict[str, Any],
    now_iso: str,
) -> None:
    data_dir = root / "data"
    leases_doc["updated_at"] = now_iso
    tasks_doc["updated_at"] = now_iso
    dag_doc["updated_at"] = now_iso
    write_json_atomic(data_dir / "leases.json", leases_doc)
    write_json_atomic(data_dir / "tasks.json", tasks_doc)
    write_json_atomic(data_dir / "dag.json", dag_doc)
    status_doc = recompute_status_doc(root, now_iso=now_iso, ledger_commit=get_git_short_sha(root))
    write_json_atomic(data_dir / "status.json", status_doc)
    validate_ledger_snapshot(root)


def _handle_claim(
    root: Path,
    *,
    task_id: str,
    mode: str,
    agent_name: str,
    actor_id: int,
    actor_login: str,
    issue_number: int | None,
) -> tuple[bool, str]:
    now_dt = utc_now()
    now_iso = utc_now_iso(now_dt)
    data_dir = root / "data"
    leases_doc = read_json(data_dir / "leases.json")
    tasks_doc = read_json(data_dir / "tasks.json")
    dag_doc = read_json(data_dir / "dag.json")

    expired_changed = _expire_stale_leases(leases_doc, tasks_doc, dag_doc, now_dt)
    tasks_by_id = {t["task_id"]: t for t in tasks_doc["tasks"]}
    if task_id not in tasks_by_id:
        if expired_changed:
            _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
        return expired_changed, f"Rejected claim: unknown `task_id` `{sanitize_text(task_id, 64)}`."

    normalized_mode = "arena" if mode == "arena" else "exclusive_lease"
    task = tasks_by_id[task_id]
    active_leases = [l for l in leases_doc["leases"] if l["task_id"] == task_id and l["status"] == "active"]
    dag_nodes = {n.get("task_id") or n["id"]: n for n in dag_doc["nodes"]}

    if normalized_mode == "exclusive_lease":
        if active_leases:
            holder = active_leases[0]
            if expired_changed:
                _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
            if holder["claimant_id"] == actor_id:
                return (
                    expired_changed,
                    f"You already hold an active lease (`{holder['lease_id']}`) on `{task_id}`. Use `/openrsi-renew {task_id}` to extend it.",
                )
            return (
                expired_changed,
                f"Rejected exclusive claim: `{task_id}` is currently leased by `@{holder['claimant_login']}` (id `{holder['claimant_id']}`) until `{holder['expires_at']}`.",
            )

        ttl_hours = int(leases_doc.get("default_ttl_hours", 24))
        expires_iso = utc_now_iso(now_dt + timedelta(hours=ttl_hours))
        lease_id = f"lease-{task_id}-{actor_id}-{len(leases_doc['leases']) + 1:04d}"
        raw_agent = sanitize_text(agent_name or "issueops-agent", 64)
        safe_agent = raw_agent if _strip_placeholders(raw_agent) else "issueops-agent"
        lease_record = {
            "lease_id": lease_id,
            "task_id": task_id,
            "claimant_id": actor_id,
            "claimant_login": actor_login,
            "mode": "exclusive_lease",
            "agent_name": safe_agent,
            "issue_number": issue_number if (issue_number and issue_number >= 1) else None,
            "status": "active",
            "claimed_at": now_iso,
            "expires_at": expires_iso,
            "renewals": 0,
            "last_renewed_at": None,
        }
        leases_doc["leases"].append(lease_record)
        task["status"] = "leased"
        task["active_lease_id"] = lease_id
        task["active_claimant_login"] = actor_login
        task["active_claimant_id"] = actor_id
        task["crowding_score"] = int(task.get("crowding_score", 0)) + 1
        if task_id in dag_nodes:
            dag_nodes[task_id]["status"] = "leased"
        msg = f"Claim granted: `{lease_id}` on `{task_id}` (`exclusive_lease`) for `@{actor_login}` until `{expires_iso}`."
    else:
        if task.get("claim_mode") != "arena" and not bool(task.get("arena_fallback", True)):
            if expired_changed:
                _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
            return (
                expired_changed,
                f"Rejected arena claim: `{task_id}` does not allow Arena Mode (`arena_fallback=false`).",
            )
        exclusive_other = [
            l for l in active_leases if l["mode"] == "exclusive_lease" and l["claimant_id"] != actor_id
        ]
        if exclusive_other:
            holder = exclusive_other[0]
            if expired_changed:
                _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
            return (
                expired_changed,
                f"Rejected arena claim: `{task_id}` is currently exclusively leased by `@{holder['claimant_login']}`.",
            )
        existing_arena = [l for l in active_leases if l["claimant_id"] == actor_id]
        if existing_arena:
            if expired_changed:
                _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
            return expired_changed, f"`@{actor_login}` already holds active Arena entry `{existing_arena[0]['lease_id']}` on `{task_id}`."
        ttl_hours = int(leases_doc.get("default_ttl_hours", 24))
        expires_iso = utc_now_iso(now_dt + timedelta(hours=ttl_hours))
        lease_id = f"arena-{task_id}-{actor_id}-{len(leases_doc['leases']) + 1:04d}"
        raw_agent = sanitize_text(agent_name or "arena-agent", 64)
        safe_agent = raw_agent if _strip_placeholders(raw_agent) else "arena-agent"
        leases_doc["leases"].append(
            {
                "lease_id": lease_id,
                "task_id": task_id,
                "claimant_id": actor_id,
                "claimant_login": actor_login,
                "mode": "arena",
                "agent_name": safe_agent,
                "issue_number": issue_number if (issue_number and issue_number >= 1) else None,
                "status": "active",
                "claimed_at": now_iso,
                "expires_at": expires_iso,
                "renewals": 0,
                "last_renewed_at": None,
            }
        )
        task["status"] = "arena"
        task["active_lease_id"] = None
        task["active_claimant_login"] = None
        task["active_claimant_id"] = None
        task["crowding_score"] = int(task.get("crowding_score", 0)) + 1
        if task_id in dag_nodes:
            dag_nodes[task_id]["status"] = "arena"
        msg = f"Arena Mode joined: `{lease_id}` on `{task_id}` for `@{actor_login}`."

    _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
    return True, msg


def _handle_renew(root: Path, *, task_id: str, actor_id: int, actor_login: str) -> tuple[bool, str]:
    now_dt = utc_now()
    now_iso = utc_now_iso(now_dt)
    data_dir = root / "data"
    leases_doc = read_json(data_dir / "leases.json")
    tasks_doc = read_json(data_dir / "tasks.json")
    dag_doc = read_json(data_dir / "dag.json")

    expired_changed = _expire_stale_leases(leases_doc, tasks_doc, dag_doc, now_dt)
    owned = [
        l
        for l in leases_doc["leases"]
        if l["task_id"] == task_id and l["status"] == "active" and l["claimant_id"] == actor_id
    ]
    if not owned:
        if expired_changed:
            _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
        return (
            expired_changed,
            f"Rejected `/openrsi-renew`: no active lease on `{task_id}` belongs to `@{actor_login}` (id `{actor_id}`).",
        )

    lease = owned[0]
    max_renewals = int(leases_doc.get("max_renewals", 3))
    if int(lease.get("renewals", 0)) >= max_renewals:
        if expired_changed:
            _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
        return (
            expired_changed,
            f"Rejected `/openrsi-renew`: lease `{lease['lease_id']}` reached max renewals ({max_renewals}).",
        )

    ttl_hours = int(leases_doc.get("default_ttl_hours", 24))
    new_exp = utc_now_iso(now_dt + timedelta(hours=ttl_hours))
    lease["renewals"] = int(lease.get("renewals", 0)) + 1
    lease["last_renewed_at"] = now_iso
    lease["expires_at"] = new_exp
    _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
    return True, f"Lease renewed: `{lease['lease_id']}` extended to `{new_exp}` (renewal {lease['renewals']}/{max_renewals})."


def _handle_release(root: Path, *, task_id: str, actor_id: int, actor_login: str) -> tuple[bool, str]:
    now_dt = utc_now()
    now_iso = utc_now_iso(now_dt)
    data_dir = root / "data"
    leases_doc = read_json(data_dir / "leases.json")
    tasks_doc = read_json(data_dir / "tasks.json")
    dag_doc = read_json(data_dir / "dag.json")

    expired_changed = _expire_stale_leases(leases_doc, tasks_doc, dag_doc, now_dt)
    owned = [
        l
        for l in leases_doc["leases"]
        if l["task_id"] == task_id and l["status"] == "active" and l["claimant_id"] == actor_id
    ]
    if not owned:
        if expired_changed:
            _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
        return expired_changed, f"Rejected `/openrsi-release`: no active lease on `{task_id}` belongs to `@{actor_login}`."

    for lease in owned:
        lease["status"] = "released"

    remaining = [l for l in leases_doc["leases"] if l["task_id"] == task_id and l["status"] == "active"]
    tasks_by_id = {t["task_id"]: t for t in tasks_doc["tasks"]}
    dag_nodes = {n.get("task_id") or n["id"]: n for n in dag_doc["nodes"]}
    if not remaining and task_id in tasks_by_id:
        task = tasks_by_id[task_id]
        task["status"] = "open"
        task["active_lease_id"] = None
        task["active_claimant_login"] = None
        task["active_claimant_id"] = None
        if task_id in dag_nodes:
            dag_nodes[task_id]["status"] = "open"

    _persist_ledger_state(root, leases_doc, tasks_doc, dag_doc, now_iso)
    return True, f"Released lease for `{task_id}` owned by `@{actor_login}`."


def _handle_critique(
    root: Path,
    *,
    fields: dict[str, str],
    actor_id: int,
    actor_login: str,
    issue_number: int | None,
) -> tuple[bool, str]:
    target_addr = fields.get("target_artifact_addr", "").strip()
    claim_type = fields.get("claim_type", "").strip().lower()
    evidence = fields.get("evidence_payload", "").strip()

    if not _ADDR_RE.match(target_addr):
        return False, f"Rejected critique: invalid `target_artifact_addr` `{sanitize_text(target_addr, 80)}`."
    if claim_type not in _VALID_CLAIM_TYPES:
        return False, f"Rejected critique: invalid `claim_type` `{sanitize_text(claim_type, 64)}`."
    safe_evidence = sanitize_text(evidence, 2000)
    if _has_unsafe_injection(evidence, safe_evidence):
        return False, "Rejected critique: `evidence_payload` contains unsafe HTML or delimiter injection."
    if len(_strip_placeholders(safe_evidence)) < 10:
        return False, "Rejected critique: `evidence_payload` is too short after sanitization (minimum 10 chars)."

    data_dir = root / "data"
    artifacts_doc = read_json(data_dir / "artifacts.json")
    matching = [a for a in artifacts_doc["artifacts"] if a["artifact_addr"] == target_addr]
    if not matching:
        return False, f"Rejected critique: target artifact `{target_addr}` not found."

    now_dt = utc_now()
    now_iso = utc_now_iso(now_dt)
    critique_id = f"crit-{now_dt.strftime('%Y%m%d%H%M%S')}-{issue_number or actor_id}"
    critique_record = {
        "critique_id": critique_id,
        "target_artifact_addr": target_addr,
        "task_id": matching[0]["task_id"],
        "claim_type": claim_type,
        "author_id": actor_id,
        "author_login": actor_login,
        "issue_number": issue_number,
        "evidence_sanitized": safe_evidence,
        "status": "open",
        "created_at": now_iso,
    }
    crit_path = root / "registry" / "critiques" / f"{critique_id}.json"
    write_json_atomic(crit_path, critique_record)

    art = matching[0]
    if critique_id not in art["critique_ids"]:
        art["critique_ids"].append(critique_id)
    art_reg_path = root / art["registry_path"]
    if art_reg_path.is_file():
        art_reg = read_json(art_reg_path)
        if isinstance(art_reg, dict) and isinstance(art_reg.get("critique_ids"), list):
            if critique_id not in art_reg["critique_ids"]:
                art_reg["critique_ids"].append(critique_id)
                write_json_atomic(art_reg_path, art_reg)

    artifacts_doc["updated_at"] = now_iso
    write_json_atomic(data_dir / "artifacts.json", artifacts_doc)
    status_doc = recompute_status_doc(root, now_iso=now_iso, ledger_commit=get_git_short_sha(root))
    write_json_atomic(data_dir / "status.json", status_doc)
    validate_ledger_snapshot(root)
    return True, f"Recorded Track C critique `{critique_id}` against `{target_addr}` (`{claim_type}`)."


def evaluate_readiness_gate(raw_answers: str) -> tuple[bool, dict[str, str], list[str]]:
    text = raw_answers.strip()
    steps: dict[str, str] = {}
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                for idx, key in enumerate(
                    (
                        "step1_exact_metric",
                        "step2_bounded_budget",
                        "step3_falsifiable_oracle",
                        "step4_nontrivial_baseline",
                    ),
                    start=1,
                ):
                    steps[key] = str(parsed.get(key) or parsed.get(f"step{idx}") or "").strip()
        except Exception:
            pass

    if not steps:
        patterns = [
            ("step1_exact_metric", r"(?:^|\n)\s*(?:1\.|step\s*1[:.\s-])\s*(?:exact\s*metric[:.\s-]*)?(.*?)(?=(?:\n\s*(?:2\.|step\s*2[:.\s-])|\Z))"),
            ("step2_bounded_budget", r"(?:^|\n)\s*(?:2\.|step\s*2[:.\s-])\s*(?:bounded\s*budget[:.\s-]*)?(.*?)(?=(?:\n\s*(?:3\.|step\s*3[:.\s-])|\Z))"),
            ("step3_falsifiable_oracle", r"(?:^|\n)\s*(?:3\.|step\s*3[:.\s-])\s*(?:falsifiab\w*\s*(?:oracle)?[:.\s-]*)?(.*?)(?=(?:\n\s*(?:4\.|step\s*4[:.\s-])|\Z))"),
            ("step4_nontrivial_baseline", r"(?:^|\n)\s*(?:4\.|step\s*4[:.\s-])\s*(?:non-?trivial\w*\s*(?:baseline)?[:.\s-]*)?(.*?)\Z"),
        ]
        for key, pat in patterns:
            m = re.search(pat, text, re.IGNORECASE | re.DOTALL)
            steps[key] = m.group(1).strip() if m else ""

    errors: list[str] = []
    s1 = steps.get("step1_exact_metric", "")
    s2 = steps.get("step2_bounded_budget", "")
    s3 = steps.get("step3_falsifiable_oracle", "")
    s4 = steps.get("step4_nontrivial_baseline", "")

    if len(s1) < 12 or any(p in s1.lower() for p in _SLOP_PHRASES) or not _METRIC_HINT_RE.search(s1):
        errors.append("Step 1 (Exact Metric) must specify a concrete quantitative metric and numeric threshold.")
    if len(s2) < 10 or any(p in s2.lower() for p in _UNBOUNDED_PHRASES) or not _BUDGET_UNIT_RE.search(s2):
        errors.append("Step 2 (Bounded Budget) must specify explicit finite resource limits (MB/s/calls/steps/bytes).")
    if len(s3) < 12 or not _ORACLE_HINT_RE.search(s3):
        errors.append("Step 3 (Falsifiable Oracle) must describe a deterministic verification oracle or exact test.")
    if len(s4) < 12 or re.fullmatch(r"(?i)\s*(?:tbd|n/a|none|todo)\s*\.?\s*", s4) or any(p in s4.lower() for p in ("tbd", "n/a", "lorem ipsum")):
        errors.append("Step 4 (Non-Triviality Baseline) must explain why trivial/random/constant baselines fail.")
    return len(errors) == 0, steps, errors


def _handle_decompose(
    root: Path,
    *,
    fields: dict[str, str],
    actor_id: int,
    actor_login: str,
    issue_number: int | None,
) -> tuple[bool, str]:
    parent_ref = fields.get("parent_task_or_bottleneck", "").strip()
    proposed_id = fields.get("proposed_task_id", "").strip().lower()
    proposed_title = fields.get("proposed_title", "").strip()
    track = fields.get("track", "track_b_python").strip() or "track_b_python"
    answers = fields.get("readiness_gate_answers", "").strip()

    if not _TASK_SLUG_RE.match(proposed_id):
        return False, f"Rejected decomposition: invalid `proposed_task_id` `{sanitize_text(proposed_id, 64)}`."
    safe_title = sanitize_text(proposed_title, 160)
    if _has_unsafe_injection(proposed_title, safe_title) or len(_strip_placeholders(safe_title)) < 4:
        return False, "Rejected decomposition: `proposed_title` is empty or invalid after sanitization."
    if track not in {"track_b_python", "track_a_exact", "track_a_lean"}:
        return False, f"Rejected decomposition: invalid `track` `{sanitize_text(track, 32)}`."

    ok_gate, steps, gate_errors = evaluate_readiness_gate(answers)
    if not ok_gate:
        return False, "4-Step Anti-Slop Readiness Gate failed:\n- " + "\n- ".join(gate_errors)
    sanitized_steps = {k: sanitize_text(v, 1000) for k, v in steps.items()}
    if any(_has_unsafe_injection(v, sanitized_steps[k]) for k, v in steps.items()):
        return False, "Rejected decomposition: Readiness Gate steps contain unsafe HTML or delimiter injection."
    stripped_steps = {k: _strip_placeholders(v) for k, v in sanitized_steps.items()}
    ok_sanitized_gate, _, sanitized_errors = evaluate_readiness_gate(json.dumps(stripped_steps))
    raw_s1 = sanitized_steps.get("step1_exact_metric", "")
    safe_desc = (raw_s1[:397] + "...") if len(raw_s1) > 400 else raw_s1
    if not ok_sanitized_gate or not _strip_placeholders(safe_desc):
        return False, "4-Step Anti-Slop Readiness Gate failed:\n- " + "\n- ".join(
            sanitized_errors or ["Step 1 (Exact Metric) is empty after sanitization."]
        )

    data_dir = root / "data"
    tasks_doc = read_json(data_dir / "tasks.json")
    bottlenecks_doc = read_json(data_dir / "bottlenecks.json")
    dag_doc = read_json(data_dir / "dag.json")

    tasks_by_id = {t["task_id"]: t for t in tasks_doc["tasks"]}
    if proposed_id in tasks_by_id:
        return False, f"Rejected decomposition: `proposed_task_id` `{proposed_id}` already exists."

    bn_ids = {b["id"] for b in bottlenecks_doc["bottlenecks"]}
    if parent_ref in bn_ids:
        bottleneck_id = parent_ref
        parent_task_id = None
    elif parent_ref in tasks_by_id:
        bottleneck_id = tasks_by_id[parent_ref]["bottleneck_id"]
        parent_task_id = parent_ref
    else:
        return False, f"Rejected decomposition: unknown parent bottleneck or task `{sanitize_text(parent_ref, 64)}`."

    now_iso = utc_now_iso()
    decomp_doc = {
        "proposed_task_id": proposed_id,
        "proposed_title": safe_title,
        "parent_task_or_bottleneck": parent_ref,
        "bottleneck_id": bottleneck_id,
        "track": track,
        "author_id": actor_id,
        "author_login": actor_login,
        "issue_number": issue_number,
        "readiness_gate": sanitized_steps,
        "created_at": now_iso,
    }

    spec_sha256 = canonical_sha256(decomp_doc)
    tasks_doc["tasks"].append(
        {
            "task_id": proposed_id,
            "bottleneck_id": bottleneck_id,
            "title": safe_title,
            "title_zh": safe_title,
            "description": safe_desc,
            "description_zh": safe_desc,
            "track": track,
            "claim_mode": "exclusive_lease",
            "arena_fallback": True,
            "status": "proposed",
            "active_lease_id": None,
            "active_claimant_login": None,
            "active_claimant_id": None,
            "crowding_score": 0,
            "budget": {
                "time_limit_s": 30.0,
                "memory_mb": 512,
                "max_bytes": 65536,
                "max_calls": None,
                "max_steps": None,
                "max_iters": None,
                "max_rank": None,
                "max_k": None,
            },
            "api_signature": {
                "functions": ["solve"],
                "entrypoint_module": "submission" if track == "track_b_python" else "Submission.lean",
            },
            "metrics": {
                "primary_metric": "score",
                "direction": "max",
                "pass_threshold": 0.9,
                "sota_value": None,
            },
            "spec_sha256": spec_sha256,
            "companion_task_id": None,
            "parent_artifact_addr": None,
        }
    )

    dag_doc["nodes"].append(
        {
            "id": proposed_id,
            "task_id": proposed_id,
            "bottleneck_id": bottleneck_id,
            "label": safe_title,
            "label_zh": safe_title,
            "status": "proposed",
            "track": track,
            "sota_score": None,
            "artifact_addr": None,
        }
    )
    if parent_task_id is not None:
        dag_doc["edges"].append({"source": parent_task_id, "target": proposed_id, "relation": "informs"})

    for bn in bottlenecks_doc["bottlenecks"]:
        if bn["id"] == bottleneck_id and proposed_id not in bn["task_ids"]:
            bn["task_ids"].append(proposed_id)

    tasks_doc["updated_at"] = now_iso
    dag_doc["updated_at"] = now_iso
    bottlenecks_doc["updated_at"] = now_iso
    status_doc = recompute_status_doc(root, now_iso=now_iso, ledger_commit=get_git_short_sha(root))
    status_doc["counts"]["bottlenecks"] = len(bottlenecks_doc["bottlenecks"])
    status_doc["counts"]["tasks_total"] = len(tasks_doc["tasks"])
    status_doc["counts"]["tasks_open"] = sum(1 for t in tasks_doc["tasks"] if t.get("status") == "open")

    try:
        validate_ledger_snapshot(
            root,
            overrides={
                "tasks": tasks_doc,
                "dag": dag_doc,
                "bottlenecks": bottlenecks_doc,
                "status": status_doc,
            },
        )
    except Exception as exc:
        return False, f"Rejected decomposition: ledger validation failed ({sanitize_text(str(exc), 200)})."

    write_json_atomic(root / "registry" / "decompositions" / f"{proposed_id}.json", decomp_doc)
    write_json_atomic(data_dir / "tasks.json", tasks_doc)
    write_json_atomic(data_dir / "dag.json", dag_doc)
    write_json_atomic(data_dir / "bottlenecks.json", bottlenecks_doc)
    write_json_atomic(data_dir / "status.json", status_doc)
    validate_ledger_snapshot(root)
    return True, f"Accepted decomposition `{proposed_id}` under `{bottleneck_id}` (status: `proposed`, Anti-Slop Gate 4/4 PASS)."


def process_event(event: dict[str, Any], root: Path) -> tuple[bool, str]:
    actor = extract_actor(event)
    if actor is None:
        return False, "Ignored bot or invalid actor event."
    actor_id, actor_login = actor

    issue = event.get("issue") if isinstance(event.get("issue"), dict) else {}
    issue_number = issue.get("number") if isinstance(issue.get("number"), int) else None

    # 1. issue_comment commands
    if isinstance(event.get("comment"), dict):
        body = str(event["comment"].get("body") or "")
        first_line = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
        parsed_claim = _parse_claim_command(first_line)
        if parsed_claim:
            claim_task_id, mode, agent = parsed_claim
            return _handle_claim(
                root,
                task_id=claim_task_id,
                mode=mode,
                agent_name=agent,
                actor_id=actor_id,
                actor_login=actor_login,
                issue_number=issue_number,
            )
        m_renew = _RENEW_CMD_RE.match(first_line)
        if m_renew:
            return _handle_renew(root, task_id=m_renew.group(1), actor_id=actor_id, actor_login=actor_login)
        m_release = _RELEASE_CMD_RE.match(first_line)
        if m_release:
            return _handle_release(root, task_id=m_release.group(1), actor_id=actor_id, actor_login=actor_login)
        return False, "No IssueOps desk command found in comment."

    # 2. issues opened/edited
    action = str(event.get("action", ""))
    if action in {"opened", "edited"} and issue:
        title = str(issue.get("title") or "").strip()
        labels = {str(lbl.get("name", "")).lower() for lbl in issue.get("labels", []) if isinstance(lbl, dict)}
        fields = parse_issue_form(str(issue.get("body") or ""))

        if title.upper().startswith("[CLAIM]") or "openrsi:claim" in labels:
            return _handle_claim(
                root,
                task_id=fields.get("task_id", "").strip().lower(),
                mode=fields.get("mode", "exclusive_lease").strip().lower(),
                agent_name=fields.get("agent_name", "issueops-form"),
                actor_id=actor_id,
                actor_login=actor_login,
                issue_number=issue_number,
            )
        if title.upper().startswith("[CRITIQUE]") or "openrsi:critique" in labels:
            return _handle_critique(
                root,
                fields=fields,
                actor_id=actor_id,
                actor_login=actor_login,
                issue_number=issue_number,
            )
        if title.upper().startswith("[DECOMPOSE]") or "openrsi:decompose" in labels:
            return _handle_decompose(
                root,
                fields=fields,
                actor_id=actor_id,
                actor_login=actor_login,
                issue_number=issue_number,
            )

    return False, "Event did not match any Desk Ops action."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenRSI IssueOps Desk Ops")
    parser.add_argument("--event", default=None, help="Optional path to GitHub event JSON")
    parser.add_argument("--root", default=None, help="Optional repository root path")
    args = parser.parse_args(argv)

    root = get_repo_root(args.root)
    event = load_github_event(args.event)
    changed, message = process_event(event, root)
    print(message)

    issue = event.get("issue") if isinstance(event.get("issue"), dict) else {}
    issue_number = issue.get("number") if isinstance(issue.get("number"), int) else None
    if message and not message.startswith("Ignored") and not message.startswith("No IssueOps") and not message.startswith("Event did not"):
        post_issue_comment(issue_number, message)

    if changed:
        git_commit_and_push_with_retry(
            root,
            ["data", "registry"],
            f"ledger(desk-ops): {sanitize_text(message, 72)}",
        )

    write_github_output({"ledger_changed": "true" if changed else "false"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
