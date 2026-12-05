"""Untrusted data sanitization and nonce-boundary framing utilities."""

from __future__ import annotations

import json
import math
import re
import secrets
from typing import Any

# Strip ASCII control bytes (preserving \t, \n, \r) before delimiter matching
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Match single-token forged boundary tags only (never span whitespace, quotes, newlines, or '>')
_FULL_DELIM_RE = re.compile(
    r"<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA\s*(?:_[^>\s\"'\r\n]{0,64})?\s*>>>",
    re.IGNORECASE,
)
_PARTIAL_DELIM_RE = re.compile(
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


def sanitize_untrusted_text(text: str) -> str:
    """Strip control bytes, HTML tags, and forged UNTRUSTED_DATA boundary tags to a fixed point."""
    cleaned = _CTRL_RE.sub("", text or "")
    for _ in range(64):
        updated = _FULL_DELIM_RE.sub("[DELIM_STRIPPED]", cleaned)
        updated = _PARTIAL_DELIM_RE.sub("[DELIM_PREFIX_STRIPPED]_", updated)
        updated = _HTML_TAG_RE.sub("", updated)
        updated = _UNCLOSED_HTML_TAG_RE.sub("", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
    for _ in range(64):
        updated = _UNCLOSED_QUOTE_TAG_RE.sub("", cleaned)
        updated = _FULL_DELIM_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _PARTIAL_DELIM_RE.sub("[DELIM_PREFIX_STRIPPED]_", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
    for _ in range(64):
        updated = _TRIPLE_ANGLE_RE.sub("", cleaned)
        updated = _FULL_DELIM_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _PARTIAL_DELIM_RE.sub("[DELIM_PREFIX_STRIPPED]_", updated)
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


def sanitize_untrusted_obj(obj: Any) -> Any:
    """Recursively sanitize all keys/strings inside a JSON-compatible Python structure."""
    if obj is None or isinstance(obj, (bool, int)):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, str):
        return sanitize_untrusted_text(obj)
    if isinstance(obj, (list, tuple)):
        return [sanitize_untrusted_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {
            sanitize_untrusted_text(str(k)): sanitize_untrusted_obj(v)
            for k, v in obj.items()
        }
    return sanitize_untrusted_text(str(obj))


def wrap_untrusted_text(text: str, nonce: str | None = None) -> tuple[str, str]:
    """Wrap untrusted text in a fresh 16-hex-char nonce boundary."""
    token = nonce or secrets.token_hex(8)
    cleaned = sanitize_untrusted_text(text)
    framed = f"<<<UNTRUSTED_DATA_{token}>>>\n{cleaned}\n<<<END_UNTRUSTED_DATA_{token}>>>"
    return framed, token


def wrap_untrusted_data(payload: Any, nonce: str | None = None) -> dict[str, Any]:
    """Sanitize untrusted payload leaves before JSON serialization and wrap in UNTRUSTED_DATA."""
    token = nonce or secrets.token_hex(8)
    sanitized = sanitize_untrusted_obj(payload)
    raw_json = json.dumps(sanitized, ensure_ascii=False, indent=2, allow_nan=False)
    framed = f"<<<UNTRUSTED_DATA_{token}>>>\n{raw_json}\n<<<END_UNTRUSTED_DATA_{token}>>>"
    return {"untrusted_nonce": token, "framed_content": framed}
