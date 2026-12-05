"""4-tier Progressive GitHub Identity Auth (A1 OAuth+PKCE, A2 Device Flow, A3 Token Exchange, A4 Issue/Gist Challenge)."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Literal

import httpx
import jwt
import pkce
from fastapi import Cookie, Depends, Header, HTTPException, Request, Response

from openrsi_backend.config import Settings
from openrsi_backend.db import DatabaseManager, parse_iso, to_iso_z, upsert_contributor, utc_now, utc_now_iso

AuthTier = Literal["A1", "A2", "A3", "A4"]
AuthMethod = Literal["bearer", "cookie"]

GITHUB_DEFAULT_HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "OpenRSI-Backend/1.0",
}

_GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


@dataclass(frozen=True)
class AuthenticatedIdentity:
    github_id: int
    github_login: str
    avatar_url: str | None
    auth_tier: AuthTier
    auth_method: AuthMethod
    session_id: str | None = None
    csrf_token: str | None = None


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> DatabaseManager:
    return request.app.state.db


async def get_github_client(request: Request) -> AsyncIterator[httpx.AsyncClient]:
    transport = getattr(request.app.state, "github_transport", None)
    if transport is not None:
        async with httpx.AsyncClient(
            transport=transport,
            timeout=10.0,
            headers=GITHUB_DEFAULT_HEADERS,
        ) as client:
            yield client
    else:
        async with httpx.AsyncClient(
            timeout=10.0,
            headers=GITHUB_DEFAULT_HEADERS,
        ) as client:
            yield client


async def fetch_github_user(
    client: httpx.AsyncClient,
    settings: Settings,
    gh_token: str,
) -> tuple[int, str, str | None]:
    """Validate upstream GitHub token via GET /user and return immutable numeric id + login."""
    api_base = settings.github_api_base.rstrip("/")
    try:
        resp = await client.get(
            f"{api_base}/user",
            headers={"Authorization": f"Bearer {gh_token}"},
        )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Failed to reach GitHub API") from exc

    if resp.status_code != 200:
        raise HTTPException(status_code=401, detail="GitHub token validation failed")

    try:
        data = resp.json()
    except ValueError as exc:
        raise HTTPException(status_code=502, detail="Invalid JSON from GitHub /user") from exc

    gh_id = data.get("id")
    gh_login = data.get("login")
    if (
        isinstance(gh_id, bool)
        or not isinstance(gh_id, int)
        or gh_id < 1
        or not isinstance(gh_login, str)
        or not gh_login.strip()
    ):
        raise HTTPException(status_code=401, detail="Invalid GitHub user payload")
    avatar_url = data.get("avatar_url") if isinstance(data.get("avatar_url"), str) else None
    return gh_id, gh_login.strip(), avatar_url


def issue_session_and_jwt(
    conn: sqlite3.Connection,
    settings: Settings,
    response: Response,
    *,
    github_id: int,
    github_login: str,
    avatar_url: str | None,
    auth_tier: AuthTier,
) -> dict[str, Any]:
    """Upsert contributor by immutable github_id, create session + CSRF + HS256 JWT, set cookie."""
    upsert_contributor(
        conn,
        github_id=github_id,
        github_login=github_login,
        avatar_url=avatar_url,
        auth_tier=auth_tier,
    )
    now = utc_now()
    expires_at = now + timedelta(seconds=settings.jwt_ttl_seconds)
    now_iso = to_iso_z(now)
    expires_iso = to_iso_z(expires_at)

    session_id = secrets.token_urlsafe(24)
    csrf_token = secrets.token_urlsafe(32)
    jti = secrets.token_urlsafe(16)

    conn.execute(
        """
        INSERT INTO sessions (session_id, github_id, csrf_token, auth_tier, issued_at, expires_at, revoked)
        VALUES (?, ?, ?, ?, ?, ?, 0)
        """,
        (session_id, github_id, csrf_token, auth_tier, now_iso, expires_iso),
    )

    payload = {
        "sub": str(github_id),
        "login": github_login,
        "tier": auth_tier,
        "sid": session_id,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    access_token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")

    response.set_cookie(
        key=settings.session_cookie_name,
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
        max_age=settings.jwt_ttl_seconds,
    )

    user_obj = {
        "github_id": github_id,
        "github_login": github_login,
        "avatar_url": avatar_url,
        "auth_tier": auth_tier,
    }
    return {
        "authenticated": True,
        "github_id": github_id,
        "github_login": github_login,
        "avatar_url": avatar_url,
        "auth_tier": auth_tier,
        "user": user_obj,
        "csrf_token": csrf_token,
        "access_token": access_token,
        "token_type": "bearer",
        "expires_at": expires_iso,
    }


def resolve_bearer_identity(
    db: DatabaseManager,
    settings: Settings,
    token: str,
) -> AuthenticatedIdentity:
    """Verify HS256 JWT and resolve live contributor row by immutable github_id."""
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            options={"require": ["sub", "exp", "sid"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired access token") from exc

    sub = claims.get("sub")
    try:
        github_id = int(str(sub))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=401, detail="Invalid token subject") from exc
    if github_id < 1:
        raise HTTPException(status_code=401, detail="Invalid contributor id in token")

    sid = claims.get("sid")
    if not isinstance(sid, str) or not sid:
        raise HTTPException(status_code=401, detail="Invalid session id in token")
    with db.connection() as conn:
        srow = conn.execute(
            "SELECT revoked, expires_at FROM sessions WHERE session_id = ? AND github_id = ?",
            (sid, github_id),
        ).fetchone()
        if srow is None or int(srow["revoked"]) == 1 or srow["expires_at"] <= utc_now_iso():
            raise HTTPException(status_code=401, detail="Session has been revoked or expired")

        crow = conn.execute(
            "SELECT github_id, github_login, avatar_url, auth_tier FROM contributors WHERE github_id = ?",
            (github_id,),
        ).fetchone()
        if crow is None:
            raise HTTPException(status_code=401, detail="Contributor account not found")

    tier = crow["auth_tier"] if crow["auth_tier"] in ("A1", "A2", "A3", "A4") else "A3"
    return AuthenticatedIdentity(
        github_id=int(crow["github_id"]),
        github_login=crow["github_login"],
        avatar_url=crow["avatar_url"],
        auth_tier=tier,
        auth_method="bearer",
        session_id=sid if isinstance(sid, str) else None,
        csrf_token=None,
    )


def resolve_cookie_identity(
    db: DatabaseManager,
    session_id: str,
) -> AuthenticatedIdentity:
    now_iso = utc_now_iso()
    with db.connection() as conn:
        row = conn.execute(
            """
            SELECT s.session_id, s.csrf_token, s.auth_tier,
                   c.github_id, c.github_login, c.avatar_url
            FROM sessions s
            JOIN contributors c ON s.github_id = c.github_id
            WHERE s.session_id = ? AND s.revoked = 0 AND s.expires_at > ?
            """,
            (session_id, now_iso),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    tier = row["auth_tier"] if row["auth_tier"] in ("A1", "A2", "A3", "A4") else "A3"
    return AuthenticatedIdentity(
        github_id=int(row["github_id"]),
        github_login=row["github_login"],
        avatar_url=row["avatar_url"],
        auth_tier=tier,
        auth_method="cookie",
        session_id=row["session_id"],
        csrf_token=row["csrf_token"],
    )


async def get_optional_identity(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    openrsi_session: str | None = Cookie(default=None, alias="openrsi_session"),
) -> AuthenticatedIdentity | None:
    settings: Settings = request.app.state.settings
    db: DatabaseManager = request.app.state.db

    if authorization:
        parts = authorization.split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return resolve_bearer_identity(db, settings, parts[1].strip())
        raise HTTPException(status_code=401, detail="Invalid Authorization header")

    cookie_val = openrsi_session or request.cookies.get(settings.session_cookie_name)
    if cookie_val:
        return resolve_cookie_identity(db, cookie_val)

    return None


async def get_current_identity(
    identity: AuthenticatedIdentity | None = Depends(get_optional_identity),
) -> AuthenticatedIdentity:
    if identity is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    return identity


def validate_redirect_target(redirect_to: str | None, settings: Settings) -> str | None:
    """Allow safe relative paths or explicit CORS origins only (prevent open redirects)."""
    if not redirect_to:
        return None
    val = redirect_to.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
        raise HTTPException(status_code=400, detail="Untrusted redirect_to target")
    if val.startswith("/"):
        path_prefix = val.split("?", 1)[0].split("#", 1)[0]
        if not val.startswith("//") and "\\" not in path_prefix:
            return val
        raise HTTPException(status_code=400, detail="Untrusted redirect_to target")
    parsed = urllib.parse.urlparse(val)
    if parsed.scheme in ("http", "https") and parsed.netloc and "\\" not in parsed.netloc:
        origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
        if origin in settings.cors_origins:
            return val
    raise HTTPException(status_code=400, detail="Untrusted redirect_to target")


def resolve_oauth_callback_uri(request: Request, settings: Settings) -> str:
    if settings.oauth_redirect_uri:
        return settings.oauth_redirect_uri
    base = str(request.base_url).rstrip("/")
    return f"{base}/api/v1/auth/github/callback"


def generate_pkce_state_pair() -> tuple[str, str, str]:
    """Generate (state, code_verifier, code_challenge) using pkce S256."""
    state = secrets.token_urlsafe(24)
    verifier, challenge = pkce.generate_pkce_pair(128)
    return state, verifier, challenge


def validate_github_login_format(login: str) -> str:
    cleaned = login.strip()
    if not _GITHUB_LOGIN_RE.fullmatch(cleaned):
        raise HTTPException(status_code=422, detail="Invalid GitHub login format")
    return cleaned


def compute_challenge_token(settings: Settings, challenge_id: str, github_login: str) -> str:
    secret = (settings.hmac_secret or settings.jwt_secret).encode("utf-8")
    sig = hmac.new(
        secret,
        f"{challenge_id}:{github_login.lower()}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    return f"openrsi-verify:{challenge_id}:{sig}"


def verify_challenge_token_hmac(
    settings: Settings,
    challenge_id: str,
    github_login: str,
    nonce_token: str,
) -> bool:
    expected = compute_challenge_token(settings, challenge_id, github_login)
    return hmac.compare_digest(expected.encode("utf-8"), nonce_token.encode("utf-8"))


def parse_github_timestamp(raw_ts: Any) -> datetime | None:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    try:
        return parse_iso(raw_ts.strip())
    except ValueError:
        return None
