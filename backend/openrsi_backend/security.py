"""Security controls: UNTRUSTED_DATA nonces, sanitization, CSRF, rate limiting, and ASGI middleware."""

from __future__ import annotations

import hmac
import json
import math
import re
import secrets
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any

from fastapi import Header, HTTPException, Request

if TYPE_CHECKING:
    from openrsi_backend.auth import AuthenticatedIdentity

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_UNTRUSTED_FULL_RE = re.compile(
    r"<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA\s*(?:_[^>\s\"'\r\n]{0,64})?\s*>>>",
    re.IGNORECASE,
)
_UNTRUSTED_PREFIX_RE = re.compile(
    r"<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA\s*_?",
    re.IGNORECASE,
)
_HTML_TAG_RE = re.compile(r"""<[A-Za-z/!?](?:[^<>'"]|"[^"]*"|'[^']*')*>""")
_UNCLOSED_HTML_TAG_RE = re.compile(r"""<[A-Za-z/!?](?:[^<>'"]|"[^"]*"|'[^']*')*(?=<|\Z)""")
_UNCLOSED_QUOTE_TAG_RE = re.compile(r"<[A-Za-z/!?][^>]*(?:>|\Z)")
_TRIPLE_ANGLE_RE = re.compile(r"<{3,}")
_ANGLE_BRACKET_RE = re.compile(r"[<>]")
_UNTRUSTED_FALLBACK_RE = re.compile(
    r"(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^\s\"'<>]*)?(?:\s*>>>)?",
    re.IGNORECASE,
)
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|]{1,200}")
_POSIX_HOME_RE = re.compile(r"/(?:home|Users|tmp|var|app)/[^\s\"'<>]{1,200}")


def strip_untrusted_delimiters(text: str) -> str:
    """Strip control characters, HTML tags, and forged UNTRUSTED_DATA delimiters to a fixed point."""
    cleaned = _CTRL_RE.sub("", text or "")
    for _ in range(64):
        updated = _UNTRUSTED_FULL_RE.sub("[DELIM_STRIPPED]", cleaned)
        updated = _UNTRUSTED_PREFIX_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _HTML_TAG_RE.sub("", updated)
        updated = _UNCLOSED_HTML_TAG_RE.sub("", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
    for _ in range(64):
        updated = _UNCLOSED_QUOTE_TAG_RE.sub("", cleaned)
        updated = _UNTRUSTED_FULL_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _UNTRUSTED_PREFIX_RE.sub("[DELIM_STRIPPED]", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
    for _ in range(64):
        updated = _TRIPLE_ANGLE_RE.sub("", cleaned)
        updated = _UNTRUSTED_FULL_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _UNTRUSTED_PREFIX_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _UNTRUSTED_FALLBACK_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _HTML_TAG_RE.sub("", updated)
        updated = _UNCLOSED_HTML_TAG_RE.sub("", updated)
        updated = _UNCLOSED_QUOTE_TAG_RE.sub("", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
        cleaned = _UNTRUSTED_FALLBACK_RE.sub("[DELIM_STRIPPED]", cleaned)
    return cleaned


def sanitize_untrusted_text(text: str | None, max_len: int = 2000) -> str:
    """Sanitize untrusted text for storage or display (Graveyard, diagnostics, MCP)."""
    if not text:
        return ""
    cleaned = strip_untrusted_delimiters(str(text))
    cleaned = _WIN_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _POSIX_HOME_RE.sub("[HOST_PATH]", cleaned)
    return cleaned[:max_len]


def sanitize_untrusted_structure(obj: Any, *, max_str_len: int = 8000) -> Any:
    """Recursively sanitize untrusted strings within dicts/lists while keeping numbers/bools intact."""
    if isinstance(obj, bool) or obj is None:
        return obj
    if isinstance(obj, (int, float)):
        if isinstance(obj, float) and not math.isfinite(obj):
            return None
        return obj
    if isinstance(obj, str):
        return sanitize_untrusted_text(obj, max_len=max_str_len)
    if isinstance(obj, dict):
        return {
            strip_untrusted_delimiters(str(k))[:128]: sanitize_untrusted_structure(
                v, max_str_len=max_str_len
            )
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [sanitize_untrusted_structure(v, max_str_len=max_str_len) for v in obj]
    return sanitize_untrusted_text(str(obj), max_len=max_str_len)


def wrap_untrusted_data(payload: Any, nonce: str | None = None) -> tuple[str, str]:
    """Wrap sanitized contributor-authored payload inside fresh UNTRUSTED_DATA_<16hex> delimiters."""
    active_nonce = nonce or secrets.token_hex(8)
    if isinstance(payload, str):
        body = sanitize_untrusted_text(payload, max_len=32_768)
    else:
        sanitized = sanitize_untrusted_structure(payload, max_str_len=8000)
        body = json.dumps(sanitized, ensure_ascii=False, indent=2, allow_nan=False)
    wrapped = f"<<<UNTRUSTED_DATA_{active_nonce}>>>\n{body}\n<<<END_UNTRUSTED_DATA_{active_nonce}>>>"
    return wrapped, active_nonce


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(self, group: str, key: str, limit: int, window_seconds: float = 60.0) -> None:
        now = time.monotonic()
        bucket_key = (group, key)
        with self._lock:
            dq = self._buckets.get(bucket_key)
            if dq is None:
                dq = deque()
                self._buckets[bucket_key] = dq
            cutoff = now - window_seconds
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, math.ceil(window_seconds - (now - dq[0])))
                raise HTTPException(
                    status_code=429,
                    detail=f"Rate limit exceeded for {group}",
                    headers={"Retry-After": str(retry_after)},
                )
            dq.append(now)


def rate_limit_key(request: Request, github_id: int | None = None) -> str:
    if github_id is not None:
        return f"user:{github_id}"
    client_host = request.client.host if request.client else "unknown"
    return f"ip:{client_host}"


def enforce_csrf_if_cookie(
    identity: AuthenticatedIdentity,
    x_openrsi_csrf: str | None = Header(default=None, alias="X-OpenRSI-CSRF"),
) -> AuthenticatedIdentity:
    """Require X-OpenRSI-CSRF header for cookie-authenticated mutations; Bearer JWT is exempt."""
    if identity.auth_method == "bearer":
        return identity
    if not identity.csrf_token or not x_openrsi_csrf:
        raise HTTPException(status_code=403, detail="Missing X-OpenRSI-CSRF header")
    if not hmac.compare_digest(
        x_openrsi_csrf.encode("utf-8"),
        identity.csrf_token.encode("utf-8"),
    ):
        raise HTTPException(status_code=403, detail="Invalid X-OpenRSI-CSRF header")
    return identity


SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
]


class SecurityAndBodyLimitMiddleware:
    """Pure ASGI middleware enforcing 512 KB request body limit and security headers without buffering SSE."""

    def __init__(self, app: Any, max_body_bytes: int = 524_288) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_security_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {k.lower() for k, _ in headers}
                for name, val in SECURITY_HEADERS:
                    if name not in existing:
                        headers.append((name, val))
                message = {**message, "headers": headers}
            await send(message)

        method = str(scope.get("method", "GET")).upper()
        if method in {"POST", "PUT", "PATCH"}:
            raw_headers = scope.get("headers", [])
            for k, v in raw_headers:
                if k.lower() == b"content-length":
                    try:
                        declared_len = int(v.decode("ascii"))
                    except ValueError:
                        declared_len = -1
                    if declared_len > self.max_body_bytes:
                        await self._send_413(send_with_security_headers)
                        return

            buffered: list[dict[str, Any]] = []
            total_bytes = 0
            while True:
                event = await receive()
                if event.get("type") != "http.request":
                    buffered.append(event)
                    break
                body_chunk = event.get("body", b"")
                total_bytes += len(body_chunk)
                if total_bytes > self.max_body_bytes:
                    await self._send_413(send_with_security_headers)
                    return
                buffered.append(event)
                if not event.get("more_body", False):
                    break

            idx = 0

            async def replay_receive() -> dict[str, Any]:
                nonlocal idx
                if idx < len(buffered):
                    ev = buffered[idx]
                    idx += 1
                    return ev
                return await receive()

            await self.app(scope, replay_receive, send_with_security_headers)
            return

        await self.app(scope, receive, send_with_security_headers)

    async def _send_413(self, send: Any) -> None:
        payload = json.dumps(
            {"detail": f"Request body exceeds limit of {self.max_body_bytes} bytes"}
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload, "more_body": False})
