"""Shared helpers for OpenRSI CI IssueOps, parsing, sanitization, and ledger updates."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import subprocess
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

_HTML_TAG_RE = re.compile(r"""<[A-Za-z/!?](?:[^<>'"]|"[^"]*"|'[^']*')*>""")
_UNCLOSED_TAG_RE = re.compile(r"""<[A-Za-z/!?](?:[^<>'"]|"[^"]*"|'[^']*')*(?=<|\Z)""")
_UNCLOSED_QUOTE_TAG_RE = re.compile(r"<[A-Za-z/!?][^>]*(?:>|\Z)")
_TRIPLE_ANGLE_RE = re.compile(r"<{3,}")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_UNTRUSTED_DELIM_RE = re.compile(
    r"<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^>\n<]*)?>>>|<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^\s\"'<>]*)?",
    re.IGNORECASE,
)
_ANGLE_BRACKET_RE = re.compile(r"[<>]")
_UNTRUSTED_FALLBACK_RE = re.compile(
    r"(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^\s\"'<>]*)?(?:\s*>>>)?",
    re.IGNORECASE,
)
_EVENT_HANDLER_RE = re.compile(r"(?i)\bon\w+\s*=")
_JS_SCHEME_RE = re.compile(r"(?i)(?:javascript|vbscript)\s*:")
_DATA_HTML_RE = re.compile(r"(?i)data\s*:\s*(?:text/html|text/javascript|application/xhtml\+xml)")
_HOST_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:Users|home|tmp|var|Windows)\\[^\s\"'<>]+|/(?:home|Users|tmp|var|root)/[^\s\"'<>]+)"
)
_OPEN_FENCE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
_HEADING_RE = re.compile(r"^###\s+(.+?)\s*$")

_FIELD_MAP: dict[str, str] = {
    "task id": "task_id",
    "task_id": "task_id",
    "mode": "mode",
    "agent name": "agent_name",
    "agent_name": "agent_name",
    "approach summary": "approach_summary",
    "approach_summary": "approach_summary",
    "track": "track",
    "parent artifact address": "parent_artifact_addr",
    "parent artifact addr": "parent_artifact_addr",
    "parent_artifact_addr": "parent_artifact_addr",
    "code payload": "code_payload",
    "code_payload": "code_payload",
    "notes": "notes",
    "target artifact address": "target_artifact_addr",
    "target artifact addr": "target_artifact_addr",
    "target_artifact_addr": "target_artifact_addr",
    "claim type": "claim_type",
    "claim_type": "claim_type",
    "evidence payload": "evidence_payload",
    "evidence_payload": "evidence_payload",
    "parent task or bottleneck": "parent_task_or_bottleneck",
    "parent_task_or_bottleneck": "parent_task_or_bottleneck",
    "proposed task id": "proposed_task_id",
    "proposed_task_id": "proposed_task_id",
    "proposed title": "proposed_title",
    "proposed_title": "proposed_title",
    "proposed title (zh)": "proposed_title_zh",
    "proposed title zh": "proposed_title_zh",
    "proposed_title_zh": "proposed_title_zh",
    "readiness gate answers": "readiness_gate_answers",
    "readiness_gate_answers": "readiness_gate_answers",
}


def get_repo_root(explicit_root: str | Path | None = None) -> Path:
    if explicit_root is not None:
        return Path(explicit_root).resolve()
    env_root = os.environ.get("OPENRSI_REPO_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    cwd = Path.cwd().resolve()
    if (cwd / "data").is_dir() and (cwd / "schemas").is_dir():
        return cwd
    return Path(__file__).resolve().parent.parent.parent


def is_dry_run() -> bool:
    return os.environ.get("OPENRSI_DRY_RUN", "").strip().lower() in {"1", "true", "yes"}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso(dt: datetime | None = None) -> str:
    target = (dt or utc_now()).astimezone(timezone.utc)
    return target.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is forbidden: {token!r}")


def assert_all_finite(obj: Any, path: str = "root") -> None:
    if isinstance(obj, bool):
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"Non-finite float at {path}: {obj!r}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            assert_all_finite(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            assert_all_finite(item, f"{path}[{idx}]")


def read_json(path: Path, strict_finite: bool = True) -> Any:
    raw = path.read_text(encoding="utf-8")
    if strict_finite:
        data = json.loads(raw, parse_constant=reject_non_finite)
        assert_all_finite(data, path.name)
        return data
    return json.loads(raw)


def write_json_atomic(path: Path, payload: Any) -> None:
    assert_all_finite(payload, path.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def canonical_sha256(obj: Any) -> str:
    assert_all_finite(obj, "canonical_sha256")
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_github_event(event_path: str | Path | None = None) -> dict[str, Any]:
    target = Path(event_path) if event_path else Path(os.environ.get("GITHUB_EVENT_PATH", ""))
    if not str(target) or not target.is_file():
        raise FileNotFoundError(f"GITHUB_EVENT_PATH not found: {target}")
    data = read_json(target, strict_finite=False)
    if not isinstance(data, dict):
        raise ValueError("GitHub event payload must be a JSON object")
    return data


def is_bot_actor(actor: dict[str, Any] | None) -> bool:
    if not isinstance(actor, dict):
        return True
    actor_type = str(actor.get("type", "")).strip()
    login = str(actor.get("login", "")).strip()
    uid = actor.get("id")
    if actor_type.lower() == "bot" or login.lower().endswith("[bot]"):
        return True
    if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
        return True
    if not login:
        return True
    return False


def extract_actor(event: dict[str, Any]) -> tuple[int, str] | None:
    sender = event.get("sender")
    if sender is not None and is_bot_actor(sender):
        return None
    if isinstance(event.get("comment"), dict):
        actor = event["comment"].get("user")
    elif isinstance(event.get("issue"), dict):
        actor = event["issue"].get("user")
    elif isinstance(event.get("pull_request"), dict):
        actor = event["pull_request"].get("user")
    else:
        actor = sender
    if is_bot_actor(actor):
        return None
    assert actor is not None
    return int(actor["id"]), str(actor["login"]).strip()


def _match_opening_fence(line: str) -> tuple[str, int, str] | None:
    m = _OPEN_FENCE_RE.match(line)
    if not m:
        return None
    fence = m.group(1)
    fence_char = fence[0]
    info = m.group(2).strip()
    # CommonMark 4.5: backtick fence info strings cannot contain backtick characters.
    if fence_char == "`" and "`" in info:
        return None
    return fence_char, len(fence), info


def _is_closing_fence(line: str, fence_char: str, fence_len: int) -> bool:
    m = _OPEN_FENCE_RE.match(line)
    if not m:
        return False
    fence = m.group(1)
    rest = m.group(2)
    return fence[0] == fence_char and len(fence) >= fence_len and rest.strip() == ""


def parse_issue_form(body: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    current_key: str | None = None
    buf: list[str] = []
    fence_char: str | None = None
    fence_len = 0

    def flush() -> None:
        if current_key is not None and current_key not in fields:
            val = "\n".join(buf).strip()
            if val.lower() == "_no response_":
                val = ""
            fields[current_key] = val

    for line in body.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if fence_char is not None:
            if _is_closing_fence(line, fence_char, fence_len):
                fence_char = None
                fence_len = 0
            if current_key is not None:
                buf.append(line)
            continue

        opened = _match_opening_fence(line)
        if opened is not None:
            fence_char, fence_len, _ = opened
            if current_key is not None:
                buf.append(line)
            continue

        m = _HEADING_RE.match(line)
        if m:
            heading_norm = re.sub(r"\s+", " ", m.group(1).strip().lower())
            mapped = _FIELD_MAP.get(heading_norm)
            if mapped is None:
                snake = re.sub(r"[^a-z0-9]+", "_", heading_norm).strip("_")
                if snake in _FIELD_MAP.values():
                    mapped = snake
            if mapped is not None and mapped not in fields and mapped != current_key:
                flush()
                current_key = mapped
                buf = []
                continue

        if current_key is not None:
            buf.append(line)

    flush()
    return fields


def extract_fenced_code(raw: str) -> str:
    text = raw.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return ""
    fence_char: str | None = None
    fence_len = 0
    buf: list[str] = []
    for line in text.split("\n"):
        if fence_char is None:
            opened = _match_opening_fence(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                buf = []
        else:
            if _is_closing_fence(line, fence_char, fence_len):
                return "\n".join(buf)
            buf.append(line)
    return text


def _strip_tags_and_delimiters(text: str) -> str:
    cleaned = _CTRL_CHAR_RE.sub("", str(text))
    for _ in range(64):
        updated = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", cleaned)
        updated = _HTML_TAG_RE.sub("", updated)
        updated = _UNCLOSED_TAG_RE.sub("", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
        cleaned = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", cleaned)
    for _ in range(64):
        updated = _UNCLOSED_QUOTE_TAG_RE.sub("", cleaned)
        updated = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
        cleaned = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", cleaned)
    for _ in range(64):
        updated = _TRIPLE_ANGLE_RE.sub("", cleaned)
        updated = _UNTRUSTED_DELIM_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _UNTRUSTED_FALLBACK_RE.sub("[DELIM_STRIPPED]", updated)
        updated = _HTML_TAG_RE.sub("", updated)
        updated = _UNCLOSED_TAG_RE.sub("", updated)
        updated = _UNCLOSED_QUOTE_TAG_RE.sub("", updated)
        if updated == cleaned:
            break
        cleaned = updated
    else:
        cleaned = _ANGLE_BRACKET_RE.sub("", updated)
        cleaned = _UNTRUSTED_FALLBACK_RE.sub("[DELIM_STRIPPED]", cleaned)
    return cleaned


def sanitize_text(text: str, max_len: int = 2000) -> str:
    cleaned = _strip_tags_and_delimiters(text)
    cleaned = _EVENT_HANDLER_RE.sub("blocked-handler=", cleaned)
    cleaned = _JS_SCHEME_RE.sub("blocked-scheme:", cleaned)
    cleaned = _DATA_HTML_RE.sub("blocked-data-html", cleaned)
    cleaned = _HOST_PATH_RE.sub("[REDACTED_PATH]", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(0, max_len - 3)] + "..."
    return cleaned


def _sanitize_value(val: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated]"
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError(f"Non-finite float in counterexample: {val!r}")
        return val
    if isinstance(val, str):
        return sanitize_text(val, max_len=256)
    if isinstance(val, list):
        return [_sanitize_value(item, depth + 1) for item in val[:32]]
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in list(val.items())[:32]:
            out[sanitize_text(str(k), max_len=64)] = _sanitize_value(v, depth + 1)
        return out
    return sanitize_text(str(val), max_len=256)


def sanitize_counterexample(obj: dict[str, Any] | None) -> dict[str, Any] | None:
    if obj is None:
        return None
    if not isinstance(obj, dict):
        return {"value": sanitize_text(str(obj), max_len=256)}
    sanitized = _sanitize_value(obj, depth=0)
    assert isinstance(sanitized, dict)
    while len(json.dumps(sanitized, ensure_ascii=False, allow_nan=False).encode("utf-8")) > 4096 and sanitized:
        last_key = list(sanitized.keys())[-1]
        del sanitized[last_key]
    return sanitized


def frame_untrusted_data(text: str) -> str:
    nonce = secrets.token_hex(8)
    cleaned = _strip_tags_and_delimiters(text)
    return f"<<<UNTRUSTED_DATA_{nonce}>>>\n{cleaned}\n<<<END_UNTRUSTED_DATA_{nonce}>>>"


def write_github_output(outputs: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT", "").strip()
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8", newline="\n") as handle:
        for key, value in outputs.items():
            safe_val = str(value).replace("\n", " ").replace("\r", " ")
            handle.write(f"{key}={safe_val}\n")


def append_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    with open(summary_path, "a", encoding="utf-8", newline="\n") as handle:
        handle.write(markdown.rstrip() + "\n")


def post_issue_comment(issue_number: int | None, body: str) -> bool:
    if is_dry_run() or issue_number is None or issue_number < 1:
        return False
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not token or not repo:
        return False
    api_base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    url = f"{api_base}/repos/{repo}/issues/{issue_number}/comments"
    payload = json.dumps({"body": body}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "openrsi-ci-bot",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return 200 <= resp.status < 300
    except urllib.error.URLError as exc:
        print(f"Warning: failed to post issue comment: {exc}", flush=True)
        return False


def get_git_short_sha(root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        sha = proc.stdout.strip()
        if proc.returncode == 0 and sha:
            return sha[:64]
    except Exception:
        pass
    return "day1-seed"


def git_commit_and_push_with_retry(
    root: Path,
    paths: list[str],
    message: str,
    max_attempts: int = 5,
) -> bool:
    if is_dry_run():
        return False
    subprocess.run(["git", "config", "user.name", "github-actions[bot]"], cwd=str(root), check=False)
    subprocess.run(
        ["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"],
        cwd=str(root),
        check=False,
    )
    existing = [p for p in paths if (root / p).exists()]
    if not existing:
        return False
    subprocess.run(["git", "add", "--", *existing], cwd=str(root), check=True)
    diff_proc = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=str(root))
    if diff_proc.returncode == 0:
        return False
    subprocess.run(["git", "commit", "-m", message], cwd=str(root), check=True)

    for attempt in range(1, max_attempts + 1):
        push_proc = subprocess.run(
            ["git", "push", "origin", "HEAD:main"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if push_proc.returncode == 0:
            return True
        if attempt == max_attempts:
            raise RuntimeError(f"git push failed after {max_attempts} attempts: {push_proc.stderr}")
        subprocess.run(["git", "fetch", "origin", "main"], cwd=str(root), check=True)
        rebase_proc = subprocess.run(
            ["git", "rebase", "origin/main"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if rebase_proc.returncode != 0:
            subprocess.run(["git", "rebase", "--abort"], cwd=str(root), check=False)
            raise RuntimeError(f"git rebase conflict on attempt {attempt}: {rebase_proc.stderr}")
    return False


def recompute_status_doc(
    root: Path,
    *,
    now_iso: str | None = None,
    ledger_commit: str | None = None,
) -> dict[str, Any]:
    data_dir = root / "data"
    status_doc = read_json(data_dir / "status.json")
    bottlenecks_doc = read_json(data_dir / "bottlenecks.json")
    tasks_doc = read_json(data_dir / "tasks.json")
    leases_doc = read_json(data_dir / "leases.json")
    artifacts_doc = read_json(data_dir / "artifacts.json")
    graveyard_doc = read_json(data_dir / "graveyard.json")

    critiques_dir = root / "registry" / "critiques"
    critique_count = (
        len(list(critiques_dir.glob("*.json")))
        if critiques_dir.is_dir()
        else int(status_doc["counts"]["critiques"])
    )

    tasks_list = tasks_doc["tasks"]
    leases_list = leases_doc["leases"]
    now_s = now_iso or utc_now_iso()

    status_doc["updated_at"] = now_s
    if ledger_commit:
        status_doc["ledger_commit"] = ledger_commit[:64]
    status_doc["counts"] = {
        "bottlenecks": len(bottlenecks_doc["bottlenecks"]),
        "tasks_total": len(tasks_list),
        "tasks_open": sum(1 for t in tasks_list if t.get("status") == "open"),
        "active_leases": sum(1 for l in leases_list if l.get("status") == "active"),
        "verified_artifacts": len(artifacts_doc["artifacts"]),
        "graveyard_entries": len(graveyard_doc["entries"]),
        "critiques": critique_count,
    }
    return status_doc


def validate_ledger_snapshot(
    root: Path,
    *,
    overrides: dict[str, dict[str, Any]] | None = None,
) -> None:
    schema = read_json(root / "schemas" / "ledger.schema.json", strict_finite=True)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    names = [
        "status",
        "bottlenecks",
        "dag",
        "tasks",
        "leases",
        "leaderboard",
        "artifacts",
        "graveyard",
        "submissions_recent",
    ]
    snapshot: dict[str, Any] = {}
    for name in names:
        if overrides is not None and name in overrides:
            doc = overrides[name]
            assert_all_finite(doc, name)
        else:
            doc = read_json(root / "data" / f"{name}.json", strict_finite=True)
        validator.validate(doc)
        snapshot[name] = doc
    validator.validate(snapshot)
