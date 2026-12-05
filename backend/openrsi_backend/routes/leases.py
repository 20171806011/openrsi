"""Atomic exclusive & arena lease routes."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from openrsi_backend.auth import AuthenticatedIdentity, get_current_identity, get_db, get_settings
from openrsi_backend.config import Settings
from openrsi_backend.db import (
    DatabaseManager,
    claim_task_atomic,
    expire_stale_if_needed,
    fetch_leases_section,
    release_lease_atomic,
    renew_lease_atomic,
)
from openrsi_backend.security import enforce_csrf_if_cookie, rate_limit_key

router = APIRouter(prefix="/api/v1", tags=["leases"])


class ClaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["exclusive_lease", "exclusive", "arena"] = "exclusive_lease"
    agent_name: str | None = Field(default=None, max_length=128)
    ttl_seconds: StrictInt | None = Field(default=None, ge=1, le=604_800)


class RenewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ttl_seconds: StrictInt | None = Field(default=None, ge=1, le=604_800)


@router.get("/leases")
def list_leases(
    task_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    claimant_id: int | None = Query(default=None, ge=1),
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    expire_stale_if_needed(db, task_id=task_id)
    with db.connection() as conn:
        return fetch_leases_section(
            conn,
            settings,
            task_id=task_id,
            status=status,
            claimant_id=claimant_id,
        )


@router.post("/tasks/{task_id}/claim", status_code=201)
def claim_task(
    task_id: str,
    payload: ClaimRequest,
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
    return claim_task_atomic(
        db,
        task_id=task_id,
        claimant_id=identity.github_id,
        requested_mode=payload.mode,
        agent_name=payload.agent_name,
        ttl_seconds=payload.ttl_seconds,
        settings=settings,
    )


@router.post("/leases/{lease_id}/renew")
def renew_lease(
    lease_id: str,
    request: Request,
    payload: RenewRequest | None = None,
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
    ttl = payload.ttl_seconds if payload else None
    return renew_lease_atomic(
        db,
        lease_id=lease_id,
        actor_github_id=identity.github_id,
        ttl_seconds=ttl,
        settings=settings,
    )


@router.post("/leases/{lease_id}/release")
def release_lease(
    lease_id: str,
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
    return release_lease_atomic(
        db,
        lease_id=lease_id,
        actor_github_id=identity.github_id,
    )
