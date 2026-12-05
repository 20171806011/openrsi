"""Leaderboard, artifact registry, graveyard, Track C critiques, contributor profile, and dual-helix export routes."""

from __future__ import annotations

import csv
import io
import json
import re
import urllib.parse
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from openrsi_backend.auth import AuthenticatedIdentity, get_current_identity, get_db, get_settings
from openrsi_backend.config import Settings
from openrsi_backend.db import (
    DatabaseManager,
    compute_leaderboard,
    expire_stale_if_needed,
    fetch_artifacts_section,
    fetch_graveyard_section,
    fetch_leases_section,
    utc_now_iso,
)
from openrsi_backend.security import (
    enforce_csrf_if_cookie,
    rate_limit_key,
    sanitize_untrusted_structure,
    strip_untrusted_delimiters,
)

router = APIRouter(prefix="/api/v1", tags=["ledger"])

_ARTIFACT_SLUG_RE = re.compile(r"^rsi-([a-z0-9-]+)-(\d{4,})$")


def _sanitize_csv_cell(value: Any) -> str:
    raw = "" if value is None else str(value)
    cleaned = strip_untrusted_delimiters(raw)
    if cleaned and cleaned[0] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        cleaned = f"'{cleaned}"
    return cleaned


def _sanitize_md_cell(value: Any) -> str:
    raw = "" if value is None else str(value)
    cleaned = strip_untrusted_delimiters(raw)
    return cleaned.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def normalize_artifact_addr(raw: str) -> str:
    decoded = urllib.parse.unquote(raw).strip()
    m = _ARTIFACT_SLUG_RE.fullmatch(decoded)
    if m:
        return f"[[rsi:{m.group(1)}:{m.group(2)}]]"
    return decoded


class CritiqueCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_artifact_addr: str = Field(pattern=r"^\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]$")
    claim_type: Literal[
        "counterexample",
        "budget_violation",
        "non_determinism",
        "proof_gap",
        "anti_cheat",
        "reproducibility",
    ]
    evidence_payload: str | dict[str, Any]
    counterexample_code: str | None = Field(default=None, max_length=65_536)


@router.get("/leaderboard")
def get_leaderboard(
    task_id: str | None = Query(default=None),
    bottleneck_id: str | None = Query(default=None),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    with db.connection() as conn:
        return compute_leaderboard(conn, task_id=task_id, bottleneck_id=bottleneck_id)


@router.get("/artifacts")
def list_artifacts(
    task_id: str | None = Query(default=None),
    contributor_id: int | None = Query(default=None, ge=0),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    with db.connection() as conn:
        return fetch_artifacts_section(conn, task_id=task_id, contributor_id=contributor_id)


@router.get("/artifacts/{artifact_addr:path}")
def get_artifact_detail(
    artifact_addr: str,
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    addr = normalize_artifact_addr(artifact_addr)
    with db.connection() as conn:
        all_arts = fetch_artifacts_section(conn)["artifacts"]
        target = next((a for a in all_arts if a["artifact_addr"] == addr), None)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Artifact {addr!r} not found")
        parent = (
            next((a for a in all_arts if a["artifact_addr"] == target["parent_addr"]), None)
            if target["parent_addr"]
            else None
        )
        children = [a for a in all_arts if a["parent_addr"] == addr]
        critiques = [
            {
                "critique_id": r["critique_id"],
                "target_artifact_addr": r["target_artifact_addr"],
                "task_id": r["task_id"],
                "author_github_id": int(r["author_github_id"]),
                "author_login": r["author_login"],
                "claim_type": r["claim_type"],
                "evidence_payload": json.loads(r["evidence_payload_json"]),
                "status": r["status"],
                "verdict": json.loads(r["verdict_json"]) if r["verdict_json"] else None,
                "created_at": r["created_at"],
                "resolved_at": r["resolved_at"],
            }
            for r in conn.execute(
                """
                SELECT cr.*, c.github_login AS author_login
                FROM critiques cr
                JOIN contributors c ON cr.author_github_id = c.github_id
                WHERE cr.target_artifact_addr = ?
                ORDER BY cr.created_at DESC
                """,
                (addr,),
            ).fetchall()
        ]
    return {
        **target,
        "parent": parent,
        "children": children,
        "critiques": critiques,
    }


@router.get("/graveyard")
def get_graveyard(
    task_id: str | None = Query(default=None),
    failure_code: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    with db.connection() as conn:
        return fetch_graveyard_section(
            conn,
            task_id=task_id,
            failure_code=failure_code,
            limit=limit,
        )


@router.get("/critiques")
def list_critiques(
    task_id: str | None = Query(default=None),
    target_artifact_addr: str | None = Query(default=None),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    query = """
        SELECT cr.*, c.github_login AS author_login
        FROM critiques cr
        JOIN contributors c ON cr.author_github_id = c.github_id
        WHERE 1=1
    """
    params: list[Any] = []
    if task_id:
        query += " AND cr.task_id = ?"
        params.append(task_id)
    if target_artifact_addr:
        query += " AND cr.target_artifact_addr = ?"
        params.append(normalize_artifact_addr(target_artifact_addr))
    query += " ORDER BY cr.created_at DESC"

    with db.connection() as conn:
        rows = conn.execute(query, params).fetchall()

    critiques = [
        {
            "critique_id": r["critique_id"],
            "target_artifact_addr": r["target_artifact_addr"],
            "task_id": r["task_id"],
            "author_github_id": int(r["author_github_id"]),
            "author_login": r["author_login"],
            "claim_type": r["claim_type"],
            "evidence_payload": json.loads(r["evidence_payload_json"]),
            "status": r["status"],
            "verdict": json.loads(r["verdict_json"]) if r["verdict_json"] else None,
            "created_at": r["created_at"],
            "resolved_at": r["resolved_at"],
        }
        for r in rows
    ]
    return {
        "schema_version": "openrsi.critiques.v1",
        "updated_at": utc_now_iso(),
        "critiques": critiques,
    }


@router.post("/critiques", status_code=202)
def create_critique(
    payload: CritiqueCreateRequest,
    request: Request,
    identity: AuthenticatedIdentity = Depends(get_current_identity),
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    enforce_csrf_if_cookie(identity, request.headers.get("X-OpenRSI-CSRF"))
    request.app.state.rate_limiter.check(
        "mutations",
        rate_limit_key(request, identity.github_id),
        settings.effective_rate_limit(settings.rate_limit_write_per_min),
    )

    if isinstance(payload.evidence_payload, str):
        if not payload.evidence_payload.strip():
            raise HTTPException(status_code=422, detail="evidence_payload cannot be empty")
    elif not payload.evidence_payload:
        raise HTTPException(status_code=422, detail="evidence_payload cannot be empty")

    sanitized_evidence = sanitize_untrusted_structure(payload.evidence_payload, max_str_len=4000)
    critique_id = f"crit-{uuid.uuid4().hex[:12]}"
    now_iso = utc_now_iso()

    with db.connection(immediate=True) as conn:
        art = conn.execute(
            "SELECT artifact_addr, task_id FROM artifacts WHERE artifact_addr = ?",
            (payload.target_artifact_addr,),
        ).fetchone()
        if art is None:
            raise HTTPException(
                status_code=404,
                detail=f"Target artifact {payload.target_artifact_addr!r} not found",
            )
        conn.execute(
            """
            INSERT INTO critiques (
                critique_id, target_artifact_addr, task_id, author_github_id,
                claim_type, evidence_payload_json, counterexample_code,
                status, verdict_json, created_at, resolved_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', NULL, ?, NULL)
            """,
            (
                critique_id,
                art["artifact_addr"],
                art["task_id"],
                identity.github_id,
                payload.claim_type,
                json.dumps(sanitized_evidence, ensure_ascii=False),
                payload.counterexample_code,
                now_iso,
            ),
        )

    request.app.state.worker.enqueue_critique(critique_id)
    return {
        "critique_id": critique_id,
        "target_artifact_addr": payload.target_artifact_addr,
        "task_id": art["task_id"],
        "claim_type": payload.claim_type,
        "status": "queued",
        "created_at": now_iso,
    }


@router.get("/contributors/{github_id}")
def get_contributor_profile(
    github_id: int,
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    expire_stale_if_needed(db)
    with db.connection() as conn:
        crow = conn.execute(
            "SELECT * FROM contributors WHERE github_id = ?",
            (github_id,),
        ).fetchone()
        if crow is None:
            raise HTTPException(status_code=404, detail=f"Contributor {github_id} not found")

        sub_total = conn.execute(
            "SELECT COUNT(*) FROM submissions WHERE contributor_id = ?",
            (github_id,),
        ).fetchone()[0]
        gy_total = conn.execute(
            "SELECT COUNT(*) FROM graveyard WHERE contributor_id = ?",
            (github_id,),
        ).fetchone()[0]
        crit_total = conn.execute(
            "SELECT COUNT(*) FROM critiques WHERE author_github_id = ?",
            (github_id,),
        ).fetchone()[0]
        arts = fetch_artifacts_section(conn, contributor_id=github_id)["artifacts"]
        leases = fetch_leases_section(
            conn, settings, claimant_id=github_id, status="active"
        )["leases"]
        lb = compute_leaderboard(conn)
        sota_count = sum(
            1 for e in lb["entries"] if e["contributor_id"] == github_id and e["is_sota"]
        )

    return {
        "github_id": int(crow["github_id"]),
        "github_login": crow["github_login"],
        "avatar_url": crow["avatar_url"],
        "auth_tier": crow["auth_tier"],
        "reputation_score": float(crow["reputation_score"]),
        "verified_count": len([a for a in arts if not a["falsified"]]),
        "sota_count": sota_count,
        "submissions_total": int(sub_total),
        "graveyard_count": int(gy_total),
        "critiques_count": int(crit_total),
        "active_leases": leases,
        "artifacts": arts,
        "created_at": crow["created_at"],
        "last_seen_at": crow["last_seen_at"],
    }


@router.get("/export/dual-helix")
def export_dual_helix(
    format: str = Query(default="json"),
    db: DatabaseManager = Depends(get_db),
) -> Response:
    fmt = format.strip().lower()
    if fmt not in ("json", "markdown", "csv"):
        raise HTTPException(status_code=422, detail="format must be 'json', 'markdown', or 'csv'")

    with db.connection() as conn:
        arts = fetch_artifacts_section(conn)["artifacts"]
        graveyard = fetch_graveyard_section(conn, limit=500)["entries"]
        crit_rows = conn.execute(
            """
            SELECT cr.critique_id, cr.target_artifact_addr, cr.task_id, cr.claim_type,
                   cr.status, cr.created_at, c.github_login AS author_login
            FROM critiques cr
            JOIN contributors c ON cr.author_github_id = c.github_id
            ORDER BY cr.created_at ASC
            """
        ).fetchall()

    events: list[dict[str, Any]] = []
    for a in arts:
        events.append(
            {
                "timestamp": a["created_at"],
                "helix": "success",
                "task_id": a["task_id"],
                "reference_id": a["artifact_addr"],
                "parent_addr": a["parent_addr"],
                "contributor_login": a["contributor_login"],
                "outcome": "falsified" if a["falsified"] else "verified_artifact",
                "score_or_code": str(a["primary_score"]),
            }
        )
    for g in graveyard:
        events.append(
            {
                "timestamp": g["created_at"],
                "helix": "failure",
                "task_id": g["task_id"],
                "reference_id": g["graveyard_id"],
                "parent_addr": None,
                "contributor_login": g["contributor_login"],
                "outcome": g["failure_code"],
                "score_or_code": g["failure_code"],
            }
        )
    for cr in crit_rows:
        events.append(
            {
                "timestamp": cr["created_at"],
                "helix": "falsification",
                "task_id": cr["task_id"],
                "reference_id": cr["critique_id"],
                "parent_addr": cr["target_artifact_addr"],
                "contributor_login": cr["author_login"],
                "outcome": cr["status"],
                "score_or_code": cr["claim_type"],
            }
        )
    events.sort(key=lambda e: e["timestamp"])

    if fmt == "json":
        payload = {
            "schema_version": "openrsi.dual_helix.v1",
            "updated_at": utc_now_iso(),
            "summary": {
                "success_events": len(arts),
                "failure_events": len(graveyard),
                "critique_events": len(crit_rows),
            },
            "events": sanitize_untrusted_structure(events),
        }
        return Response(
            content=json.dumps(payload, ensure_ascii=False, indent=2),
            media_type="application/json",
        )

    if fmt == "markdown":
        lines = [
            "# OpenRSI Dual-Helix RSI Trajectory",
            "",
            f"- Verified Artifacts: {len(arts)}",
            f"- Failure Graveyard Entries: {len(graveyard)}",
            f"- Track C Critiques: {len(crit_rows)}",
            "",
            "| Timestamp | Helix | Task | Reference | Contributor | Outcome | Score / Code |",
            "|---|---|---|---|---|---|---|",
        ]
        for ev in events:
            lines.append(
                f"| {_sanitize_md_cell(ev['timestamp'])} | {_sanitize_md_cell(ev['helix'])} | "
                f"{_sanitize_md_cell(ev['task_id'])} | {_sanitize_md_cell(ev['reference_id'])} | "
                f"{_sanitize_md_cell(ev['contributor_login'])} | {_sanitize_md_cell(ev['outcome'])} | "
                f"{_sanitize_md_cell(ev['score_or_code'])} |"
            )
        return Response(content="\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["timestamp", "helix", "task_id", "reference_id", "parent_addr", "contributor_login", "outcome", "score_or_code"]
    )
    for ev in events:
        writer.writerow(
            [
                _sanitize_csv_cell(ev["timestamp"]),
                _sanitize_csv_cell(ev["helix"]),
                _sanitize_csv_cell(ev["task_id"]),
                _sanitize_csv_cell(ev["reference_id"]),
                _sanitize_csv_cell(ev["parent_addr"] or ""),
                _sanitize_csv_cell(ev["contributor_login"]),
                _sanitize_csv_cell(ev["outcome"]),
                _sanitize_csv_cell(ev["score_or_code"]),
            ]
        )
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8")
