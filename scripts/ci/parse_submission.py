"""Parse IssueOps / PR submissions and emit canonical SubmissionEnvelope JSON."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any

_ROOT_FOR_IMPORT = str(Path(__file__).resolve().parent.parent.parent)
if _ROOT_FOR_IMPORT not in sys.path:
    sys.path.insert(0, _ROOT_FOR_IMPORT)

from jsonschema import Draft202012Validator, FormatChecker

from scripts.ci.common import (
    extract_actor,
    extract_fenced_code,
    get_repo_root,
    load_github_event,
    parse_iso_utc,
    parse_issue_form,
    read_json,
    sha256_text,
    utc_now,
    utc_now_iso,
    write_github_output,
    write_json_atomic,
)

_SUBMIT_HEAD_RE = re.compile(r"^/openrsi-(?:re)?submit\s+([a-z0-9-]+)(?:$|\s+(.*)$)")
_TRACK_VAL_RE = re.compile(r"^track_[ab]_[a-z]+$")
_SUBMIT_CMD_RE = re.compile(
    r"^/openrsi-(?:re)?submit\s+([a-z0-9-]+)(?:\s+--track\s+(track_[ab]_[a-z]+))?(?:\s+--parent\s+(\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]))?(?=\s|$)"
)


def _parse_submit_command(line: str) -> tuple[str, str, str | None] | None:
    m = _SUBMIT_HEAD_RE.match(line)
    if not m:
        return None
    task_id = m.group(1)
    rest = (m.group(2) or "").strip()
    track = ""
    parent_addr: str | None = None
    tokens = rest.split()
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--track" and idx + 1 < len(tokens):
            cand = tokens[idx + 1]
            if _TRACK_VAL_RE.fullmatch(cand):
                track = cand
            idx += 1
        elif tok.startswith("--track="):
            cand = tok.split("=", 1)[1]
            if _TRACK_VAL_RE.fullmatch(cand):
                track = cand
        elif tok == "--parent" and idx + 1 < len(tokens):
            cand = tokens[idx + 1]
            if _ADDR_RE.fullmatch(cand):
                parent_addr = cand
            idx += 1
        elif tok.startswith("--parent="):
            cand = tok.split("=", 1)[1]
            if _ADDR_RE.fullmatch(cand):
                parent_addr = cand
        idx += 1
    return task_id, track, parent_addr
_PR_SUBMISSION_RE = re.compile(r"^submissions/([a-z0-9-]+)/.+")
_ADDR_RE = re.compile(r"^\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]$")
_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9_./~^{}-]{1,128}$")
_TASK_ID_SEG_RE = re.compile(r"^[a-z0-9-]+$")
_CTRL_OR_NUL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _is_safe_git_ref(ref: str) -> bool:
    if not ref or ref.startswith("-") or len(ref) > 128:
        return False
    return bool(_SAFE_GIT_REF_RE.fullmatch(ref)) and ".." not in ref and "@{" not in ref


def _is_unsafe_path_syntax(raw_path: str) -> bool:
    if not isinstance(raw_path, str) or not raw_path or raw_path.strip() != raw_path:
        return True
    if _CTRL_OR_NUL_RE.search(raw_path) or "\\" in raw_path:
        return True
    if raw_path.startswith("/") or PurePosixPath(raw_path).is_absolute():
        return True
    parts = raw_path.split("/")
    if ":" in parts[0]:
        return True
    if any(seg in {"", ".", ".."} for seg in parts):
        return True
    return False


def _validate_pr_submission_path(root: Path, rel_path: str) -> str:
    if _is_unsafe_path_syntax(rel_path):
        raise ValueError(f"Unsafe PR submission path rejected: {rel_path!r}")
    parts = rel_path.split("/")
    if len(parts) < 3 or parts[0] != "submissions" or not _TASK_ID_SEG_RE.fullmatch(parts[1]):
        raise ValueError(f"PR submission path must be under submissions/<task_id>/: {rel_path!r}")
    if "day1-baseline" in parts[2:]:
        raise ValueError(f"PR cannot target day1-baseline path: {rel_path!r}")
    sub_root = (root / "submissions").resolve()
    candidate = (root / PurePosixPath(rel_path)).resolve()
    if not candidate.is_relative_to(sub_root) or candidate == sub_root:
        raise ValueError(f"PR submission path resolves outside submissions/: {rel_path!r}")
    return rel_path


def _git_commit_exists(root: Path, ref: str) -> bool:
    if not _is_safe_git_ref(ref):
        return False
    proc = subprocess.run(
        ["git", "cat-file", "-e", f"{ref}^{{commit}}"],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return proc.returncode == 0


def _resolve_pr_head_ref(
    root: Path,
    head_sha: str,
    *,
    pr_number: int | None = None,
) -> str | None:
    if head_sha and _git_commit_exists(root, head_sha):
        return head_sha

    if isinstance(pr_number, int) and pr_number >= 1:
        fetch_proc = subprocess.run(
            ["git", "fetch", "--depth=1", "origin", f"refs/pull/{pr_number}/head"],
            cwd=str(root),
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if fetch_proc.returncode == 0:
            if head_sha:
                if _git_commit_exists(root, head_sha):
                    return head_sha
            else:
                rev_proc = subprocess.run(
                    ["git", "rev-parse", "--verify", "FETCH_HEAD^{commit}"],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                )
                if rev_proc.returncode == 0 and rev_proc.stdout.strip():
                    return rev_proc.stdout.strip()

    if head_sha and _is_safe_git_ref(head_sha):
        subprocess.run(
            ["git", "fetch", "--depth=1", "origin", head_sha],
            cwd=str(root),
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if _git_commit_exists(root, head_sha):
            return head_sha

    return None


def _fetch_pr_files_git(
    root: Path,
    base_sha: str,
    head_sha: str,
    *,
    pr_number: int | None = None,
) -> list[str]:
    if not _is_safe_git_ref(base_sha):
        return []
    if not _git_commit_exists(root, base_sha):
        subprocess.run(
            ["git", "fetch", "--depth=1", "origin", base_sha],
            cwd=str(root),
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
    if not _git_commit_exists(root, base_sha):
        return []

    head_ref = _resolve_pr_head_ref(root, head_sha, pr_number=pr_number)
    if not head_ref:
        return []

    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-only",
            "--diff-filter=ACMRT",
            base_sha,
            head_ref,
            "--",
        ],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if proc.returncode != 0:
        return []
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def _fetch_pr_files_api(repo: str, pr_number: int) -> list[dict[str, Any]]:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not repo or not token:
        return []
    api_base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    url = f"{api_base}/repos/{repo}/pulls/{pr_number}/files?per_page=100"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "openrsi-ci-bot",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data if isinstance(data, list) else []
    except Exception:
        return []


def _is_trusted_github_raw_url(raw_url: str) -> bool:
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    api_host = (urllib.parse.urlparse(os.environ.get("GITHUB_API_URL", "https://api.github.com")).hostname or "").lower()
    server_host = (urllib.parse.urlparse(os.environ.get("GITHUB_SERVER_URL", "https://github.com")).hostname or "").lower()
    return host in {"raw.githubusercontent.com", "github.com", api_host, server_host}


def _fetch_pr_file_api_content(
    repo: str,
    head_sha: str,
    rel_path: str,
    *,
    raw_url: str | None = None,
) -> str | None:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        return None
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "openrsi-ci-bot",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if repo and head_sha:
        api_base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        quoted_path = urllib.parse.quote(rel_path, safe="/")
        quoted_ref = urllib.parse.quote(head_sha, safe="")
        url = f"{api_base}/repos/{repo}/contents/{quoted_path}?ref={quoted_ref}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if (
                    isinstance(data, dict)
                    and data.get("encoding") == "base64"
                    and isinstance(data.get("content"), str)
                ):
                    return base64.b64decode(data["content"]).decode("utf-8")
                if not raw_url and isinstance(data, dict) and isinstance(data.get("download_url"), str):
                    raw_url = data["download_url"]
        except Exception:
            pass

    if raw_url and _is_trusted_github_raw_url(raw_url):
        raw_req = urllib.request.Request(
            raw_url,
            headers={
                "Authorization": f"Bearer {token}",
                "User-Agent": "openrsi-ci-bot",
            },
        )
        try:
            with urllib.request.urlopen(raw_req, timeout=20) as resp:
                return resp.read().decode("utf-8")
        except Exception:
            pass

    return None


def _read_pr_file_content(
    root: Path,
    head_sha: str,
    rel_path: str,
    *,
    pr_number: int | None = None,
    repo: str = "",
    raw_url: str | None = None,
) -> str:
    normalized_rel = _validate_pr_submission_path(root, rel_path)

    head_ref = _resolve_pr_head_ref(root, head_sha, pr_number=pr_number)
    if head_ref:
        proc = subprocess.run(
            ["git", "show", f"{head_ref}:{normalized_rel}"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if proc.returncode == 0:
            return proc.stdout

    api_content = _fetch_pr_file_api_content(repo, head_sha, normalized_rel, raw_url=raw_url)
    if api_content is not None:
        return api_content

    raise FileNotFoundError(
        f"Could not read PR submission file {normalized_rel!r} at {head_sha or 'PR head'} via git or GitHub API"
    )


def build_submission_envelope(
    event: dict[str, Any],
    root: Path,
    *,
    only_tracks: set[str] | None = None,
    exclude_tracks: set[str] | None = None,
) -> tuple[bool, dict[str, Any] | None, str]:
    actor = extract_actor(event)
    if actor is None:
        return False, None, "Ignored bot or invalid actor event."
    actor_id, actor_login = actor

    tasks_doc = read_json(root / "data" / "tasks.json")
    tasks_by_id = {t["task_id"]: t for t in tasks_doc["tasks"]}
    leases_doc = read_json(root / "data" / "leases.json")

    task_id = ""
    track = ""
    parent_addr: str | None = None
    code = ""
    source_channel = "github_issue"
    issue_number: int | None = None
    submission_id = ""

    # Case A: pull_request touching submissions/<task_id>/...
    if isinstance(event.get("pull_request"), dict):
        pr = event["pull_request"]
        pr_number = pr.get("number")
        pr_num_int = pr_number if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number >= 1 else None
        source_channel = "github_pr"
        issue_number = pr_num_int
        base_sha = str((pr.get("base") or {}).get("sha") or "")
        head_sha = str((pr.get("head") or {}).get("sha") or "")
        repo = (
            os.environ.get("GITHUB_REPOSITORY", "").strip()
            or str((event.get("repository") or {}).get("full_name") or "").strip()
        )

        api_raw_urls: dict[str, str] = {}
        if event.get("changed_files") is not None:
            raw_files = [str(f) for f in event["changed_files"]]
        else:
            raw_files = _fetch_pr_files_git(root, base_sha, head_sha, pr_number=pr_num_int)
            if not raw_files and pr_num_int is not None:
                api_files = _fetch_pr_files_api(repo, pr_num_int)
                raw_files = []
                for item in api_files:
                    if str(item.get("status", "")) == "removed":
                        continue
                    fname = str(item.get("filename", ""))
                    if fname:
                        raw_files.append(fname)
                        if isinstance(item.get("raw_url"), str):
                            api_raw_urls[fname] = item["raw_url"]

        changed_files: list[str] = []
        for f in raw_files:
            if _is_unsafe_path_syntax(f):
                return False, None, f"Rejected unsafe PR submission path: {f!r}"
            parts = f.split("/")
            if len(parts) >= 3 and parts[0] == "submissions" and _TASK_ID_SEG_RE.fullmatch(parts[1]):
                if "day1-baseline" in parts[2:]:
                    continue
                try:
                    changed_files.append(_validate_pr_submission_path(root, f))
                except ValueError as exc:
                    return False, None, str(exc)

        if not changed_files:
            return False, None, "PR does not contain a non-baseline submission file under submissions/<task_id>/..."
        target_rel = changed_files[0]
        m_pr = _PR_SUBMISSION_RE.match(target_rel)
        assert m_pr is not None
        task_id = m_pr.group(1)
        code = _read_pr_file_content(
            root,
            head_sha,
            target_rel,
            pr_number=pr_num_int,
            repo=repo,
            raw_url=api_raw_urls.get(target_rel),
        )
        submission_id = f"pr-{pr_num_int or 0}-{sha256_text(code)[:10]}"

    # Case B: issue_comment /openrsi-submit
    elif isinstance(event.get("comment"), dict):
        comment = event["comment"]
        issue = event.get("issue") if isinstance(event.get("issue"), dict) else {}
        issue_number = issue.get("number") if isinstance(issue.get("number"), int) else None
        body = str(comment.get("body") or "")
        first_line = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
        parsed_cmd = _parse_submit_command(first_line)
        if not parsed_cmd:
            return False, None, "Comment does not contain /openrsi-submit command."
        task_id, track, parent_addr = parsed_cmd
        code = extract_fenced_code(body)
        if code == body.strip() and first_line in code:
            code = code[len(first_line) :].strip()
        submission_id = f"gh-comment-{comment.get('id', 0)}"

    # Case C: issues [SUBMISSION]
    elif isinstance(event.get("issue"), dict) and str(event.get("action", "")) in {"opened", "edited"}:
        issue = event["issue"]
        title = str(issue.get("title") or "").strip()
        labels = {str(lbl.get("name", "")).lower() for lbl in issue.get("labels", []) if isinstance(lbl, dict)}
        if not (title.upper().startswith("[SUBMISSION]") or "openrsi:submission" in labels):
            return False, None, "Issue is not a [SUBMISSION]."
        fields = parse_issue_form(str(issue.get("body") or ""))
        task_id = fields.get("task_id", "").strip().lower()
        track = fields.get("track", "").strip()
        raw_parent = fields.get("parent_artifact_addr", "").strip()
        parent_addr = raw_parent if raw_parent and _ADDR_RE.match(raw_parent) else None
        code = extract_fenced_code(fields.get("code_payload", ""))
        issue_number = issue.get("number") if isinstance(issue.get("number"), int) else None
        submission_id = f"gh-issue-{issue_number or 0}-{sha256_text(code)[:8]}"
    else:
        return False, None, "Event is not a submission trigger."

    if task_id not in tasks_by_id:
        return False, None, f"Unknown task_id: {task_id!r}"
    task = tasks_by_id[task_id]
    if not track:
        track = task["track"]
    if track != task["track"]:
        return False, None, f"Track mismatch for {task_id}: got {track!r}, expected {task['track']!r}"

    if only_tracks and track not in only_tracks:
        return False, None, f"Skipped track {track} (only_tracks={sorted(only_tracks)})"
    if exclude_tracks and track in exclude_tracks:
        return False, None, f"Skipped track {track} (exclude_tracks={sorted(exclude_tracks)})"

    # Enforce exclusive lease ownership if task is leased
    now_dt = utc_now()
    active_exclusive = [
        l
        for l in leases_doc["leases"]
        if l["task_id"] == task_id
        and l["status"] == "active"
        and l["mode"] == "exclusive_lease"
        and parse_iso_utc(l["expires_at"]) > now_dt
    ]
    if task.get("status") == "leased" and active_exclusive:
        if all(l["claimant_id"] != actor_id for l in active_exclusive):
            holder = active_exclusive[0]
            return (
                False,
                None,
                f"Rejected submission: `{task_id}` is exclusively leased by `@{holder['claimant_login']}` (id {holder['claimant_id']}).",
            )

    code_bytes = code.encode("utf-8")
    if not (1 <= len(code_bytes) <= 262_144):
        return False, None, f"Code payload size out of bounds: {len(code_bytes)} bytes"

    envelope = {
        "schema_version": "openrsi.submission.v1",
        "submission_id": submission_id,
        "task_id": task_id,
        "track": track,
        "contributor_id": actor_id,
        "contributor_login": actor_login,
        "source_channel": source_channel,
        "issue_number": issue_number,
        "parent_artifact_addr": parent_addr,
        "code": code,
        "code_sha256": sha256_text(code),
        "submitted_at": utc_now_iso(),
    }

    sub_schema = read_json(root / "schemas" / "submission.v1.schema.json", strict_finite=True)
    Draft202012Validator(sub_schema, format_checker=FormatChecker()).validate(envelope)
    return True, envelope, f"Routed submission {submission_id} for {task_id} ({track})."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parse and route OpenRSI submission into SubmissionEnvelope JSON")
    parser.add_argument("--out", default="submission_envelope.json", help="Output path for SubmissionEnvelope JSON")
    parser.add_argument("--event", default=None, help="Optional path to GitHub event JSON")
    parser.add_argument("--root", default=None, help="Optional repository root path")
    parser.add_argument("--only-track", action="append", default=[], help="Only emit envelope for specified track")
    parser.add_argument("--exclude-track", action="append", default=[], help="Exclude specified track")
    args = parser.parse_args(argv)

    root = get_repo_root(args.root)
    event = load_github_event(args.event)
    should_verify, envelope, message = build_submission_envelope(
        event,
        root,
        only_tracks=set(args.only_track) if args.only_track else None,
        exclude_tracks=set(args.exclude_track) if args.exclude_track else None,
    )
    print(message)

    outputs: dict[str, str] = {"should_verify": "true" if should_verify else "false"}
    if should_verify and envelope is not None:
        write_json_atomic(Path(args.out), envelope)
        outputs.update(
            {
                "task_id": envelope["task_id"],
                "track": envelope["track"],
                "submission_id": envelope["submission_id"],
                "is_lean": "true" if envelope["track"] == "track_a_lean" else "false",
            }
        )
    write_github_output(outputs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
