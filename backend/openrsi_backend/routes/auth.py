"""Auth routes for 4-tier GitHub identity (A1-A4), session introspection, and logout."""

from __future__ import annotations

import re
import secrets
import urllib.parse
from datetime import timedelta
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator

from openrsi_backend.auth import (
    AuthenticatedIdentity,
    compute_challenge_token,
    fetch_github_user,
    generate_pkce_state_pair,
    get_current_identity,
    get_db,
    get_github_client,
    get_optional_identity,
    get_settings,
    issue_session_and_jwt,
    parse_github_timestamp,
    resolve_oauth_callback_uri,
    validate_github_login_format,
    validate_redirect_target,
    verify_challenge_token_hmac,
)
from openrsi_backend.config import Settings
from openrsi_backend.db import DatabaseManager, parse_iso, to_iso_z, utc_now, utc_now_iso
from openrsi_backend.security import enforce_csrf_if_cookie, rate_limit_key

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _check_auth_rate_limit(request: Request, settings: Settings) -> None:
    limiter = request.app.state.rate_limiter
    limiter.check(
        "auth",
        rate_limit_key(request),
        settings.effective_rate_limit(settings.rate_limit_auth_per_min),
    )


class DevicePollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_code: str = Field(min_length=4, max_length=256)


class TokenExchangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    github_token: str = Field(min_length=1, max_length=512)


class ChallengeStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    github_login: str = Field(min_length=1, max_length=64)
    channel: Literal["issue", "issue_comment", "gist"] = "issue"


_GITHUB_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class ChallengeVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: str = Field(min_length=4, max_length=128)
    gist_id: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    issue_number: StrictInt | None = Field(default=None, ge=1)
    comment_id: StrictInt | None = Field(default=None, ge=1)
    owner: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    repo: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")

    @field_validator("gist_id", "owner", "repo")
    @classmethod
    def _validate_github_path_segment(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value in {".", ".."} or not _GITHUB_PATH_SEGMENT_RE.fullmatch(value):
            raise ValueError("must match ^[A-Za-z0-9._-]+$ and cannot be '.' or '..'")
        return value


@router.get("/providers")
def get_auth_providers(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    a1_ok = bool(settings.github_client_id and settings.github_client_secret)
    a2_ok = bool(settings.github_client_id)
    return {
        "providers": [
            {
                "tier": "A1",
                "id": "A1",
                "name": "oauth_pkce",
                "configured": a1_ok,
                "enabled": a1_ok,
                "requires_secret": True,
            },
            {
                "tier": "A2",
                "id": "A2",
                "name": "device_flow",
                "configured": a2_ok,
                "enabled": a2_ok,
                "requires_secret": False,
            },
            {
                "tier": "A3",
                "id": "A3",
                "name": "token_exchange",
                "configured": True,
                "enabled": True,
                "requires_secret": False,
            },
            {
                "tier": "A4",
                "id": "A4",
                "name": "ownership_challenge",
                "configured": True,
                "enabled": True,
                "requires_secret": False,
            },
        ]
    }


@router.get("/me")
def get_me(identity: AuthenticatedIdentity = Depends(get_current_identity)) -> dict[str, Any]:
    user_obj = {
        "github_id": identity.github_id,
        "github_login": identity.github_login,
        "avatar_url": identity.avatar_url,
        "auth_tier": identity.auth_tier,
    }
    return {
        "authenticated": True,
        "github_id": identity.github_id,
        "github_login": identity.github_login,
        "avatar_url": identity.avatar_url,
        "auth_tier": identity.auth_tier,
        "user": user_obj,
        "csrf_token": identity.csrf_token,
        "auth_method": identity.auth_method,
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    identity: AuthenticatedIdentity | None = Depends(get_optional_identity),
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, str]:
    _check_auth_rate_limit(request, settings)
    if identity is not None and identity.auth_method == "cookie":
        enforce_csrf_if_cookie(identity, request.headers.get("X-OpenRSI-CSRF"))
    if identity is not None and identity.session_id:
        with db.connection(immediate=True) as conn:
            conn.execute(
                "UPDATE sessions SET revoked = 1 WHERE session_id = ?",
                (identity.session_id,),
            )
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    return {"status": "logged_out"}


@router.get("/github/login")
def a1_oauth_login(
    request: Request,
    redirect_to: str | None = Query(default=None),
    format: Literal["redirect", "json"] = Query(default="redirect"),
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> Any:
    _check_auth_rate_limit(request, settings)
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(status_code=503, detail="GitHub OAuth (A1) is not configured")

    safe_redirect = validate_redirect_target(redirect_to, settings)
    state, code_verifier, code_challenge = generate_pkce_state_pair()
    now = utc_now()
    expires = now + timedelta(seconds=600)
    with db.connection(immediate=True) as conn:
        conn.execute(
            """
            INSERT INTO oauth_states (state, code_verifier, redirect_uri, created_at, expires_at, used)
            VALUES (?, ?, ?, ?, ?, 0)
            """,
            (state, code_verifier, safe_redirect, to_iso_z(now), to_iso_z(expires)),
        )

    callback_uri = resolve_oauth_callback_uri(request, settings)
    params = urllib.parse.urlencode(
        {
            "client_id": settings.github_client_id,
            "redirect_uri": callback_uri,
            "scope": "read:user",
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    authorize_url = f"{settings.github_web_base.rstrip('/')}/login/oauth/authorize?{params}"
    if format == "json":
        return {"authorize_url": authorize_url, "state": state}
    return RedirectResponse(url=authorize_url, status_code=302)


@router.get("/github/callback")
async def a1_oauth_callback(
    request: Request,
    response: Response,
    code: str = Query(min_length=1),
    state: str = Query(min_length=1),
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
    gh_client: httpx.AsyncClient = Depends(get_github_client),
) -> Any:
    _check_auth_rate_limit(request, settings)
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(status_code=503, detail="GitHub OAuth (A1) is not configured")

    now_iso = utc_now_iso()
    with db.connection(immediate=True) as conn:
        row = conn.execute(
            "SELECT state, code_verifier, redirect_uri FROM oauth_states WHERE state = ? AND used = 0 AND expires_at > ?",
            (state, now_iso),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=400, detail="Invalid, expired, or replayed OAuth state")
        cur = conn.execute(
            "UPDATE oauth_states SET used = 1 WHERE state = ? AND used = 0",
            (state,),
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=400, detail="OAuth state already consumed")
        code_verifier = row["code_verifier"]
        redirect_uri = row["redirect_uri"]

    callback_uri = resolve_oauth_callback_uri(request, settings)
    web_base = settings.github_web_base.rstrip("/")
    try:
        tok_resp = await gh_client.post(
            f"{web_base}/login/oauth/access_token",
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": code,
                "redirect_uri": callback_uri,
                "code_verifier": code_verifier,
            },
            headers={"Accept": "application/json"},
        )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Failed to reach GitHub OAuth token endpoint") from exc

    if tok_resp.status_code != 200:
        raise HTTPException(status_code=401, detail="GitHub OAuth token exchange rejected")
    tok_data = tok_resp.json()
    gh_token = tok_data.get("access_token")
    if not isinstance(gh_token, str) or not gh_token:
        raise HTTPException(status_code=401, detail=tok_data.get("error_description") or "Missing GitHub access token")

    try:
        gh_id, gh_login, avatar_url = await fetch_github_user(gh_client, settings, gh_token)
    finally:
        del gh_token

    if redirect_uri:
        redir = RedirectResponse(url=redirect_uri, status_code=302)
        with db.connection(immediate=True) as conn:
            issue_session_and_jwt(
                conn,
                settings,
                redir,
                github_id=gh_id,
                github_login=gh_login,
                avatar_url=avatar_url,
                auth_tier="A1",
            )
        return redir

    with db.connection(immediate=True) as conn:
        return issue_session_and_jwt(
            conn,
            settings,
            response,
            github_id=gh_id,
            github_login=gh_login,
            avatar_url=avatar_url,
            auth_tier="A1",
        )


@router.post("/github/device/start")
async def a2_device_start(
    request: Request,
    settings: Settings = Depends(get_settings),
    gh_client: httpx.AsyncClient = Depends(get_github_client),
) -> dict[str, Any]:
    _check_auth_rate_limit(request, settings)
    if not settings.github_client_id:
        raise HTTPException(status_code=503, detail="GitHub Device Flow (A2) is not configured")

    web_base = settings.github_web_base.rstrip("/")
    try:
        resp = await gh_client.post(
            f"{web_base}/login/device/code",
            data={"client_id": settings.github_client_id, "scope": "read:user"},
            headers={"Accept": "application/json"},
        )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Failed to reach GitHub device code endpoint") from exc

    if resp.status_code != 200:
        raise HTTPException(status_code=502, detail="GitHub device flow initiation failed")
    data = resp.json()
    return {
        "device_code": data["device_code"],
        "user_code": data["user_code"],
        "verification_uri": data["verification_uri"],
        "expires_in": data.get("expires_in", 900),
        "interval": data.get("interval", 5),
    }


@router.post("/github/device/poll")
async def a2_device_poll(
    payload: DevicePollRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
    gh_client: httpx.AsyncClient = Depends(get_github_client),
) -> Any:
    _check_auth_rate_limit(request, settings)
    if not settings.github_client_id:
        raise HTTPException(status_code=503, detail="GitHub Device Flow (A2) is not configured")

    web_base = settings.github_web_base.rstrip("/")
    try:
        resp = await gh_client.post(
            f"{web_base}/login/oauth/access_token",
            data={
                "client_id": settings.github_client_id,
                "device_code": payload.device_code,
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            },
            headers={"Accept": "application/json"},
        )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Failed to reach GitHub device poll endpoint") from exc

    if resp.status_code != 200:
        raise HTTPException(status_code=401, detail="Device code expired or rejected")

    data = resp.json()
    err = data.get("error")
    if err in ("authorization_pending", "slow_down"):
        return JSONResponse(
            status_code=202,
            content={"status": "pending", "error": err, "interval": data.get("interval", 5)},
        )
    if err:
        raise HTTPException(status_code=401, detail=f"Device flow error: {err}")

    gh_token = data.get("access_token")
    if not isinstance(gh_token, str) or not gh_token:
        raise HTTPException(status_code=401, detail="Missing access_token from GitHub")

    try:
        gh_id, gh_login, avatar_url = await fetch_github_user(gh_client, settings, gh_token)
    finally:
        del gh_token

    with db.connection(immediate=True) as conn:
        return issue_session_and_jwt(
            conn,
            settings,
            response,
            github_id=gh_id,
            github_login=gh_login,
            avatar_url=avatar_url,
            auth_tier="A2",
        )


@router.post("/github/token-exchange")
async def a3_token_exchange(
    payload: TokenExchangeRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
    gh_client: httpx.AsyncClient = Depends(get_github_client),
) -> dict[str, Any]:
    _check_auth_rate_limit(request, settings)
    gh_token = payload.github_token.strip()
    if not gh_token:
        raise HTTPException(status_code=422, detail="github_token cannot be blank")

    try:
        gh_id, gh_login, avatar_url = await fetch_github_user(gh_client, settings, gh_token)
    finally:
        del gh_token

    with db.connection(immediate=True) as conn:
        return issue_session_and_jwt(
            conn,
            settings,
            response,
            github_id=gh_id,
            github_login=gh_login,
            avatar_url=avatar_url,
            auth_tier="A3",
        )


@router.post("/github/challenge/start")
def a4_challenge_start(
    payload: ChallengeStartRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    _check_auth_rate_limit(request, settings)
    login = validate_github_login_format(payload.github_login)
    channel = "issue_comment" if payload.channel in ("issue", "issue_comment") else "gist"

    challenge_id = secrets.token_urlsafe(16)
    nonce_token = compute_challenge_token(settings, challenge_id, login)
    now = utc_now()
    expires = now + timedelta(seconds=settings.challenge_ttl_seconds)

    with db.connection(immediate=True) as conn:
        conn.execute(
            """
            INSERT INTO auth_challenges (
                challenge_id, github_login, channel, nonce_token, target_ref,
                created_at, expires_at, used
            ) VALUES (?, ?, ?, ?, NULL, ?, ?, 0)
            """,
            (challenge_id, login, channel, nonce_token, to_iso_z(now), to_iso_z(expires)),
        )

    if channel == "gist":
        instructions = f"Create a public GitHub Gist containing: {nonce_token}"
    else:
        instructions = (
            f"Post a comment on {settings.challenge_issue_owner}/{settings.challenge_issue_repo}"
            f"#{settings.challenge_issue_number} containing: {nonce_token}"
        )

    return {
        "challenge_id": challenge_id,
        "github_login": login,
        "channel": channel,
        "nonce_token": nonce_token,
        "challenge_token": nonce_token,
        "expires_at": to_iso_z(expires),
        "instructions": instructions,
    }


@router.post("/github/challenge/verify")
async def a4_challenge_verify(
    payload: ChallengeVerifyRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    db: DatabaseManager = Depends(get_db),
    gh_client: httpx.AsyncClient = Depends(get_github_client),
) -> dict[str, Any]:
    _check_auth_rate_limit(request, settings)
    now_iso = utc_now_iso()

    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM auth_challenges WHERE challenge_id = ?",
            (payload.challenge_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(status_code=400, detail="Unknown challenge_id")
    if int(row["used"]) != 0:
        raise HTTPException(status_code=409, detail="Challenge already used")
    if row["expires_at"] <= now_iso:
        raise HTTPException(status_code=410, detail="Challenge expired")

    expected_login = row["github_login"]
    nonce_token = row["nonce_token"]
    if not verify_challenge_token_hmac(settings, row["challenge_id"], expected_login, nonce_token):
        raise HTTPException(status_code=401, detail="Challenge HMAC integrity failed")

    # Floor to whole seconds to match GitHub 1-second timestamp precision
    challenge_floor = parse_iso(row["created_at"]).replace(microsecond=0)
    api_base = settings.github_api_base.rstrip("/")
    channel = row["channel"]

    gh_id: int | None = None
    gh_login: str | None = None
    avatar_url: str | None = None

    if channel == "gist":
        if not payload.gist_id:
            raise HTTPException(status_code=422, detail="gist_id is required for gist challenge")
        try:
            resp = await gh_client.get(f"{api_base}/gists/{payload.gist_id}")
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail="Failed to fetch GitHub gist") from exc
        if resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Gist not found or inaccessible")
        gist = resp.json()
        owner_obj = gist.get("owner") or {}
        owner_login = str(owner_obj.get("login", ""))
        owner_id = owner_obj.get("id")
        if owner_login.lower() != expected_login.lower():
            raise HTTPException(status_code=403, detail="Gist owner does not match challenged login")
        created_dt = parse_github_timestamp(gist.get("created_at"))
        if created_dt is None or created_dt < challenge_floor:
            raise HTTPException(status_code=401, detail="Gist predates ownership challenge")
        files = gist.get("files") or {}
        found_nonce = any(
            isinstance(fobj, dict) and nonce_token in str(fobj.get("content", ""))
            for fobj in files.values()
        )
        if not found_nonce:
            raise HTTPException(status_code=401, detail="Challenge nonce not found in gist contents")
        if isinstance(owner_id, bool) or not isinstance(owner_id, int) or owner_id < 1:
            raise HTTPException(status_code=401, detail="Invalid gist owner github_id")
        gh_id = owner_id
        gh_login = owner_login
        avatar_url = owner_obj.get("avatar_url") if isinstance(owner_obj.get("avatar_url"), str) else None

    else:
        owner = (payload.owner or settings.challenge_issue_owner).strip()
        repo = (payload.repo or settings.challenge_issue_repo).strip()
        issue_num = payload.issue_number or settings.challenge_issue_number

        if payload.comment_id is not None:
            url = f"{api_base}/repos/{owner}/{repo}/issues/comments/{payload.comment_id}"
            try:
                resp = await gh_client.get(url)
            except httpx.HTTPError as exc:
                raise HTTPException(status_code=502, detail="Failed to fetch GitHub comment") from exc
            if resp.status_code != 200:
                raise HTTPException(status_code=401, detail="Comment not found")
            comments = [resp.json()]
        else:
            url = f"{api_base}/repos/{owner}/{repo}/issues/{issue_num}/comments?per_page=100&sort=created&direction=desc"
            try:
                resp = await gh_client.get(url)
            except httpx.HTTPError as exc:
                raise HTTPException(status_code=502, detail="Failed to fetch GitHub issue comments") from exc
            if resp.status_code != 200:
                raise HTTPException(status_code=401, detail="Issue comments inaccessible")
            raw_comments = resp.json()
            comments = raw_comments if isinstance(raw_comments, list) else []

        matched_wrong_author = False
        matched_stale = False
        for comment in comments:
            if not isinstance(comment, dict):
                continue
            body = str(comment.get("body", ""))
            if nonce_token not in body:
                continue
            user_obj = comment.get("user") or {}
            c_login = str(user_obj.get("login", ""))
            c_id = user_obj.get("id")
            if c_login.lower() != expected_login.lower():
                matched_wrong_author = True
                continue
            created_dt = parse_github_timestamp(comment.get("created_at"))
            if created_dt is None or created_dt < challenge_floor:
                matched_stale = True
                continue
            if not isinstance(c_id, bool) and isinstance(c_id, int) and c_id >= 1:
                gh_id = c_id
                gh_login = c_login
                avatar_url = user_obj.get("avatar_url") if isinstance(user_obj.get("avatar_url"), str) else None
                break

        if gh_id is None or gh_login is None:
            if matched_wrong_author:
                raise HTTPException(status_code=403, detail="Comment author does not match challenged login")
            if matched_stale:
                raise HTTPException(status_code=401, detail="Comment predates ownership challenge")
            raise HTTPException(status_code=401, detail="Matching challenge comment not found")

    with db.connection(immediate=True) as conn:
        cur = conn.execute(
            "UPDATE auth_challenges SET used = 1 WHERE challenge_id = ? AND used = 0 AND expires_at > ?",
            (payload.challenge_id, utc_now_iso()),
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=409, detail="Challenge already consumed or expired")
        return issue_session_and_jwt(
            conn,
            settings,
            response,
            github_id=gh_id,
            github_login=gh_login,
            avatar_url=avatar_url,
            auth_tier="A4",
        )
