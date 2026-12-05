"""Submission creation, status polling, and real-time SSE streaming routes."""

from __future__ import annotations

import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from openrsi_verifier.models import SubmissionEnvelope, TrackType
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from openrsi_backend.auth import AuthenticatedIdentity, get_current_identity, get_db, get_settings
from openrsi_backend.config import Settings
from openrsi_backend.db import (
    DatabaseManager,
    expire_stale_leases,
    fetch_submissions_recent_section,
    utc_now_iso,
)
from openrsi_backend.security import enforce_csrf_if_cookie, rate_limit_key, sanitize_untrusted_text

router = APIRouter(prefix="/api/v1/submissions", tags=["submissions"])


class SubmissionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9-]+$")
    code: str = Field(min_length=1)
    track: TrackType | None = None
    parent_artifact_addr: str | None = Field(
        default=None, pattern=r"^\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]$"
    )
    agent_name: str | None = Field(default=None, max_length=128)
    lease_id: str | None = Field(default=None, max_length=64)


@router.post("", status_code=202)
def create_submission(
    payload: SubmissionCreateRequest,
    request: Request,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    enforce_csrf_if_cookie(identity, request.headers.get("X-OpenRSI-CSRF"))
    request.app.state.rate_limiter.check(
        "submissions",
        rate_limit_key(request, identity.github_id),
        settings.effective_rate_limit(settings.rate_limit_submit_per_min),
    )

    code_bytes = len(payload.code.encode("utf-8"))
    if code_bytes == 0 or code_bytes > settings.max_code_bytes:
        raise HTTPException(
            status_code=422,
            detail=f"code UTF-8 length must be 1..{settings.max_code_bytes} bytes (got {code_bytes})",
        )

    now_iso = utc_now_iso()
    sub_id = f"sub-{uuid.uuid4().hex[:12]}"

    with db.connection(immediate=True) as conn:
        active_cnt = conn.execute(
            "SELECT COUNT(*) FROM submissions WHERE contributor_id = ? AND status IN ('queued', 'running')",
            (identity.github_id,),
        ).fetchone()[0]
        if int(active_cnt) >= settings.max_concurrent_submissions_per_user:
            raise HTTPException(
                status_code=429,
                detail=f"Max concurrent active submissions ({settings.max_concurrent_submissions_per_user}) exceeded",
                headers={"Retry-After": "10"},
            )

        task_row = conn.execute(
            "SELECT task_id, track, claim_mode FROM tasks WHERE task_id = ?",
            (payload.task_id,),
        ).fetchone()
        if task_row is None:
            raise HTTPException(status_code=404, detail=f"Task {payload.task_id!r} not found")

        resolved_track: TrackType = task_row["track"]
        if payload.track is not None and payload.track != resolved_track:
            raise HTTPException(
                status_code=422,
                detail=f"Track mismatch: task requires {resolved_track!r}, got {payload.track!r}",
            )

        expire_stale_leases(conn, task_id=payload.task_id, now_iso=now_iso)
        active_leases = conn.execute(
            """
            SELECT lease_id, claimant_id, mode
            FROM leases
            WHERE task_id = ? AND status = 'active' AND expires_at > ?
            """,
            (payload.task_id, now_iso),
        ).fetchall()

        matched_lease_id: str | None = payload.lease_id
        if payload.lease_id is not None:
            lrow = conn.execute(
                "SELECT lease_id, task_id, claimant_id, status FROM leases WHERE lease_id = ?",
                (payload.lease_id,),
            ).fetchone()
            if lrow is None:
                raise HTTPException(status_code=404, detail="Specified lease_id not found")
            if int(lrow["claimant_id"]) != identity.github_id:
                raise HTTPException(status_code=403, detail="Lease does not belong to current contributor")
            if lrow["task_id"] != payload.task_id or lrow["status"] != "active":
                raise HTTPException(status_code=409, detail="Specified lease is not active for this task")
        else:
            excl = next((r for r in active_leases if r["mode"] == "exclusive_lease"), None)
            if excl is not None:
                if int(excl["claimant_id"]) != identity.github_id:
                    raise HTTPException(
                        status_code=409,
                        detail=f"Task {payload.task_id!r} is exclusively leased by another contributor",
                    )
                matched_lease_id = excl["lease_id"]
            else:
                own_arena = next(
                    (
                        r
                        for r in active_leases
                        if r["mode"] == "arena" and int(r["claimant_id"]) == identity.github_id
                    ),
                    None,
                )
                if own_arena is not None:
                    matched_lease_id = own_arena["lease_id"]

        if payload.parent_artifact_addr is not None:
            parent_row = conn.execute(
                "SELECT 1 FROM artifacts WHERE artifact_addr = ?",
                (payload.parent_artifact_addr,),
            ).fetchone()
            if parent_row is None:
                raise HTTPException(
                    status_code=404,
                    detail=f"Parent artifact {payload.parent_artifact_addr!r} not found",
                )

        try:
            envelope = SubmissionEnvelope.from_code(
                submission_id=sub_id,
                task_id=payload.task_id,
                track=resolved_track,
                code=payload.code,
                contributor_id=identity.github_id,
                contributor_login=identity.github_login,
                source_channel="live_api",
                issue_number=None,
                parent_artifact_addr=payload.parent_artifact_addr,
            )
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc

        clean_agent = (
            sanitize_untrusted_text(payload.agent_name.strip(), max_len=128).strip() or None
            if isinstance(payload.agent_name, str) and payload.agent_name.strip()
            else None
        )
        conn.execute(
            """
            INSERT INTO submissions (
                submission_id, task_id, contributor_id, lease_id, parent_artifact_addr,
                source_channel, track, agent_name, envelope_json, code_sha256,
                status, created_at
            ) VALUES (?, ?, ?, ?, ?, 'live_api', ?, ?, ?, ?, 'queued', ?)
            """,
            (
                sub_id,
                payload.task_id,
                identity.github_id,
                matched_lease_id,
                payload.parent_artifact_addr,
                resolved_track,
                clean_agent,
                envelope.model_dump_json(),
                envelope.code_sha256,
                now_iso,
            ),
        )

    request.app.state.worker.enqueue_submission(sub_id)
    return {
        "submission_id": sub_id,
        "task_id": payload.task_id,
        "track": resolved_track,
        "status": "queued",
        "code_sha256": envelope.code_sha256,
        "stream_url": f"/api/v1/submissions/{sub_id}/stream",
        "poll_url": f"/api/v1/submissions/{sub_id}",
    }


@router.get("")
def list_recent_submissions(
    task_id: str | None = Query(default=None),
    contributor_id: int | None = Query(default=None, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    with db.connection() as conn:
        return fetch_submissions_recent_section(
            conn,
            task_id=task_id,
            contributor_id=contributor_id,
            limit=limit,
        )


@router.get("/{submission_id}")
def get_submission_status(
    submission_id: str,
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    with db.connection() as conn:
        row = conn.execute(
            """
            SELECT s.*, c.github_login AS contributor_login
            FROM submissions s
            JOIN contributors c ON s.contributor_id = c.github_id
            WHERE s.submission_id = ?
            """,
            (submission_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Submission {submission_id!r} not found")
    verdict = json.loads(row["verdict_json"]) if row["verdict_json"] else None
    return {
        "submission_id": row["submission_id"],
        "task_id": row["task_id"],
        "contributor_id": int(row["contributor_id"]),
        "contributor_login": row["contributor_login"],
        "track": row["track"],
        "source_channel": row["source_channel"],
        "status": row["status"],
        "passed": bool(row["passed"]) if row["passed"] is not None else None,
        "failure_code": row["failure_code"],
        "primary_score": float(row["primary_score"]) if row["primary_score"] is not None else None,
        "artifact_addr": row["artifact_addr"],
        "sandbox_tier": row["sandbox_tier"],
        "verdict": verdict,
        "created_at": row["created_at"],
        "verified_at": row["verified_at"],
    }


@router.get("/{submission_id}/stream")
async def stream_submission_events(
    submission_id: str,
    request: Request,
    db: DatabaseManager = Depends(get_db),
) -> Any:
    with db.connection() as conn:
        exists = conn.execute(
            "SELECT 1 FROM submissions WHERE submission_id = ?",
            (submission_id,),
        ).fetchone()
    if exists is None:
        raise HTTPException(status_code=404, detail=f"Submission {submission_id!r} not found")
    return request.app.state.worker.create_sse_response(submission_id)
