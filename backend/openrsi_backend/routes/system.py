"""System routes: /api/v1/health, /api/v1/snapshot, and /join.txt."""

from __future__ import annotations

import hashlib
import json

from fastapi import APIRouter, Depends, Response
from fastapi.responses import PlainTextResponse
from openrsi_verifier.sandbox import detect_sandbox_tier

from openrsi_backend.auth import get_db, get_settings
from openrsi_backend.config import Settings
from openrsi_backend.db import DatabaseManager, build_snapshot, utc_now_iso

router = APIRouter(tags=["system"])


@router.get("/api/v1/health")
def health_check(
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict:
    try:
        sandbox_tier = detect_sandbox_tier(settings.sandbox_tier)
    except Exception:
        sandbox_tier = "subprocess_watchdog"

    with db.connection() as conn:
        t_cnt = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        a_cnt = conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
        g_cnt = conn.execute("SELECT COUNT(*) FROM graveyard").fetchone()[0]
        l_cnt = conn.execute("SELECT COUNT(*) FROM leases WHERE status = 'active'").fetchone()[0]

    digest_src = json.dumps({"t": t_cnt, "a": a_cnt, "g": g_cnt, "l": l_cnt}, sort_keys=True)
    ledger_hash = hashlib.sha256(digest_src.encode("utf-8")).hexdigest()[:16]

    a1_ok = bool(settings.github_client_id and settings.github_client_secret)
    a2_ok = bool(settings.github_client_id)
    return {
        "status": "ok",
        "mode": "live",
        "version": settings.version,
        "sandbox_tier": sandbox_tier,
        "auth_tiers": {
            "A1": a1_ok,
            "A2": a2_ok,
            "A3": True,
            "A4": True,
        },
        "ledger_hash": ledger_hash,
        "timestamp": utc_now_iso(),
    }


@router.get("/api/v1/snapshot")
def get_snapshot(
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict:
    return build_snapshot(db, settings)


@router.get("/join.txt", response_class=PlainTextResponse)
@router.get("/api/v1/join.txt", response_class=PlainTextResponse)
def get_join_manifest(settings: Settings = Depends(get_settings)) -> Response:
    return PlainTextResponse(
        content=settings.resolve_join_txt(),
        media_type="text/plain; charset=utf-8",
    )
