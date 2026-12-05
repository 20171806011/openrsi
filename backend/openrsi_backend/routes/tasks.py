"""Routes for bottlenecks, research DAG, tasks catalog, and 4-Step Anti-Slop Gate."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from openrsi_backend.auth import AuthenticatedIdentity, get_current_identity, get_db, get_settings
from openrsi_backend.config import Settings
from openrsi_backend.db import (
    DatabaseManager,
    expire_stale_if_needed,
    fetch_bottlenecks_section,
    fetch_dag_section,
    fetch_tasks_list,
    utc_now_iso,
)
from openrsi_backend.gate import (
    DecompositionProposal,
    build_defaults_for_new_task,
    resolve_bottleneck_id,
    validate_decomposition,
)
from openrsi_backend.security import enforce_csrf_if_cookie, rate_limit_key, sanitize_untrusted_text

router = APIRouter(prefix="/api/v1", tags=["tasks"])


@router.get("/bottlenecks")
def list_bottlenecks(db: DatabaseManager = Depends(get_db)) -> dict[str, Any]:
    with db.connection() as conn:
        return fetch_bottlenecks_section(conn)


@router.get("/dag")
def get_dag(db: DatabaseManager = Depends(get_db)) -> dict[str, Any]:
    expire_stale_if_needed(db)
    with db.connection() as conn:
        return fetch_dag_section(conn)


@router.get("/tasks")
def list_tasks(
    bottleneck_id: str | None = Query(default=None),
    track: str | None = Query(default=None),
    status: str | None = Query(default=None),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    expire_stale_if_needed(db)
    with db.connection() as conn:
        tasks = fetch_tasks_list(
            conn,
            bottleneck_id=bottleneck_id,
            track=track,
            status=status,
        )
    return {
        "schema_version": "openrsi.tasks.v1",
        "updated_at": utc_now_iso(),
        "tasks": tasks,
    }


@router.get("/tasks/{task_id}")
def get_task_detail(task_id: str, db: DatabaseManager = Depends(get_db)) -> dict[str, Any]:
    expire_stale_if_needed(db, task_id=task_id)
    with db.connection() as conn:
        tasks = fetch_tasks_list(conn)
        match = next((t for t in tasks if t["task_id"] == task_id), None)
        if match is None:
            raise HTTPException(status_code=404, detail=f"Task {task_id!r} not found")
        active_leases = [
            dict(r)
            for r in conn.execute(
                """
                SELECT l.lease_id, l.task_id, l.claimant_id, c.github_login AS claimant_login,
                       l.mode, l.agent_name, l.status, l.claimed_at, l.expires_at, l.renewals
                FROM leases l
                JOIN contributors c ON l.claimant_id = c.github_id
                WHERE l.task_id = ? AND l.status = 'active' AND l.expires_at > ?
                ORDER BY l.claimed_at ASC
                """,
                (task_id, utc_now_iso()),
            ).fetchall()
        ]
    return {**match, "active_leases": active_leases}


@router.post("/tasks/decompose/validate")
def validate_task_decomposition(
    proposal: DecompositionProposal,
    request: Request,
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    request.app.state.rate_limiter.check(
        "mutations",
        rate_limit_key(request),
        settings.effective_rate_limit(settings.rate_limit_write_per_min),
    )
    with db.connection() as conn:
        result = validate_decomposition(conn, proposal)
    return result.model_dump()


@router.post("/tasks", status_code=201)
def create_decomposed_task(
    proposal: DecompositionProposal,
    request: Request,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> Any:
    enforce_csrf_if_cookie(identity, request.headers.get("X-OpenRSI-CSRF"))
    request.app.state.rate_limiter.check(
        "mutations",
        rate_limit_key(request, identity.github_id),
        settings.effective_rate_limit(settings.rate_limit_write_per_min),
    )

    tid = proposal.proposed_task_id.strip()
    with db.connection(immediate=True) as conn:
        existing = conn.execute(
            "SELECT 1 FROM tasks WHERE task_id = ?", (tid,)
        ).fetchone()
        if existing is not None:
            raise HTTPException(status_code=409, detail=f"Task {tid!r} already exists")

        gate_result = validate_decomposition(conn, proposal)
        if not gate_result.passed:
            return JSONResponse(status_code=422, content=gate_result.model_dump())

        bn_id, _ = resolve_bottleneck_id(conn, proposal)
        assert bn_id is not None
        specs = build_defaults_for_new_task(proposal)
        import hashlib

        spec_sha = hashlib.sha256(
            json.dumps(
                {"task_id": tid, "track": proposal.track, **specs},
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()
        now_iso = utc_now_iso()
        conn.execute(
            """
            INSERT INTO tasks (
                task_id, bottleneck_id, title, title_zh, description, description_zh,
                track, claim_mode, arena_fallback, status,
                budget_json, api_signature_json, metrics_json,
                spec_sha256, companion_task_id, parent_artifact_addr,
                readiness_json, created_by_github_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, NULL, NULL, ?, ?, ?)
            """,
            (
                tid,
                bn_id,
                sanitize_untrusted_text(proposal.effective_title(), max_len=160).strip(),
                sanitize_untrusted_text(proposal.effective_title_zh(), max_len=160).strip(),
                sanitize_untrusted_text(proposal.effective_description(), max_len=4000).strip(),
                sanitize_untrusted_text(proposal.effective_description_zh(), max_len=4000).strip(),
                proposal.track,
                proposal.claim_mode,
                1 if proposal.arena_fallback else 0,
                json.dumps(specs["budget"], allow_nan=False),
                json.dumps(specs["api_signature"], allow_nan=False),
                json.dumps(specs["metrics"], allow_nan=False),
                spec_sha,
                gate_result.model_dump_json(),
                identity.github_id,
                now_iso,
            ),
        )
        parent_ref = proposal.parent_task_or_bottleneck.strip()
        parent_task_row = conn.execute(
            "SELECT task_id FROM tasks WHERE task_id = ?", (parent_ref,)
        ).fetchone()
        if parent_task_row is not None:
            conn.execute(
                "INSERT OR IGNORE INTO dag_edges (source, target, relation) VALUES (?, ?, 'informs')",
                (parent_ref, tid),
            )
        tasks = fetch_tasks_list(conn)
        created = next(t for t in tasks if t["task_id"] == tid)
        return created
