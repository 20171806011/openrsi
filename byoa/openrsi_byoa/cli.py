"""OpenRSI BYOA CLI (`openrsi-cli`)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from openrsi_byoa.client import (
    AuthRequiredError,
    OpenRSIClient,
    OpenRSIClientError,
    PatValidationError,
    validate_github_pat,
)
from openrsi_byoa.untrusted import sanitize_untrusted_text, wrap_untrusted_data


def _configure_stdio_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _make_client(args: argparse.Namespace) -> OpenRSIClient:
    return OpenRSIClient(
        live_url=getattr(args, "live_url", None),
        pages_url=getattr(args, "pages_url", None),
        mode=getattr(args, "mode", None),
        token=getattr(args, "token", None),
        github_token=getattr(args, "github_token", None),
    )


def _cmd_status(args: argparse.Namespace, client: OpenRSIClient) -> int:
    res = client.get_status()
    if getattr(args, "json", False):
        _print_json(res)
    else:
        st = res.get("status", {})
        counts = st.get("counts", {})
        print(f"Mode: {res.get('mode')}")
        if res.get("live_url"):
            print(f"Live URL: {res['live_url']}")
        if res.get("pages_url"):
            print(f"Pages URL: {res['pages_url']}")
        print(
            f"Tasks: {counts.get('tasks_total', '?')} total / {counts.get('tasks_open', '?')} open | "
            f"Leases: {counts.get('active_leases', 0)} | Artifacts: {counts.get('verified_artifacts', 0)}"
        )
    return 0


def _cmd_auth(args: argparse.Namespace, client: OpenRSIClient) -> int:
    if args.me:
        me = client.auth_me()
        if getattr(args, "json", False):
            _print_json(me)
        else:
            print(f"Authenticated as {me.get('github_login')} (id={me.get('github_id')})")
        return 0

    if args.gh_cli:
        gh_bin = shutil.which("gh")
        if not gh_bin:
            raise OpenRSIClientError("GitHub CLI (`gh`) not found on PATH.")
        proc = subprocess.run([gh_bin, "auth", "token"], capture_output=True, text=True, timeout=15)
        if proc.returncode != 0 or not proc.stdout.strip():
            raise OpenRSIClientError("`gh auth token` failed; run `gh auth login` first.")
        pat = proc.stdout.strip()
    else:
        pat = (args.pat or client.github_token or "").strip()

    if args.validate_pat:
        info = validate_github_pat(pat, check_remote=not args.offline)
        if getattr(args, "json", False):
            _print_json(info)
        else:
            print(f"Classic PAT valid (scopes={info.get('scopes')})")
        return 0

    tier = (args.tier or "").lower()
    if tier == "a2":
        if args.device_code:
            res = client.auth_a2_device_poll(args.device_code, save=not args.no_save)
        else:
            res = client.auth_a2_device_start()
        _print_json(res) if getattr(args, "json", False) else print(json.dumps(res, ensure_ascii=False))
        return 0

    if tier == "a4":
        if args.challenge_id:
            res = client.auth_a4_challenge_verify(
                args.challenge_id,
                issue_number=args.issue_number,
                gist_id=args.gist_id,
                save=not args.no_save,
            )
        else:
            if not args.login:
                raise OpenRSIClientError("--login is required for A4 challenge start.")
            res = client.auth_a4_challenge_start(args.login, channel=args.channel or "issue")
        _print_json(res) if getattr(args, "json", False) else print(json.dumps(res, ensure_ascii=False))
        return 0

    # Default / A3 token exchange if live mode, else PAT validation
    if pat:
        validate_github_pat(pat, check_remote=False)
        if client.resolve_mode() == "live":
            res = client.auth_a3_token_exchange(pat, save=not args.no_save)
            _print_json(res) if getattr(args, "json", False) else print("Authenticated via A3 token exchange.")
            return 0
        info = validate_github_pat(pat, check_remote=not args.offline)
        _print_json(info) if getattr(args, "json", False) else print("Classic GitHub PAT verified for GitHub-Native Mode.")
        return 0

    raise OpenRSIClientError(
        "Provide --pat <ghp_...>, --gh-cli, --tier a2, --tier a4, or set GITHUB_TOKEN / OPENRSI_JWT."
    )


def _cmd_tasks(args: argparse.Namespace, client: OpenRSIClient) -> int:
    if args.tasks_action == "list":
        res = client.list_tasks(
            bottleneck_id=args.bottleneck,
            track=args.track,
            status=args.status,
        )
        if getattr(args, "json", False):
            _print_json(res)
        else:
            for t in res.get("tasks", []):
                tid = t.get("task_id", "")
                bn = t.get("bottleneck_id", "")
                trk = t.get("track", "")
                st = t.get("status", "")
                title = sanitize_untrusted_text(str(t.get("title", "")))
                print(f"{tid:28s} {bn} {trk:15s} [{st}] {title}")
        return 0

    if args.tasks_action == "show":
        t = client.get_task(args.task_id)
        if getattr(args, "json", False):
            _print_json(t)
        else:
            print(f"Task: {t.get('task_id')} ({t.get('bottleneck_id')}, {t.get('track')})")
            print(f"Title: {sanitize_untrusted_text(str(t.get('title', '')))}")
            print(f"Status: {t.get('status')} | Crowding: {t.get('crowding_score', 0)}")
            print(f"Budget: {json.dumps(t.get('budget', {}), ensure_ascii=False)}")
            print(f"Signature: {json.dumps(t.get('api_signature', {}), ensure_ascii=False)}")
            print(f"Metrics: {json.dumps(t.get('metrics', {}), ensure_ascii=False)}")
        return 0

    raise OpenRSIClientError(f"Unknown tasks action: {args.tasks_action}")


def _cmd_claim(args: argparse.Namespace, client: OpenRSIClient) -> int:
    mode = "arena" if args.arena else "exclusive"
    res = client.claim_task(
        args.task_id,
        mode=mode,
        agent_name=args.agent_name,
        ttl_seconds=args.ttl_seconds,
        execute_github=args.execute,
    )
    if getattr(args, "json", False):
        _print_json(res)
    else:
        if res.get("lease_id"):
            print(f"Claimed {args.task_id}: lease_id={res['lease_id']} mode={res.get('mode')}")
        else:
            print(f"IssueOps Command: {res.get('issueops_command')}")
            print(f"Deep-Link: {res.get('deeplink')}")
    return 0


def _cmd_renew(args: argparse.Namespace, client: OpenRSIClient) -> int:
    res = client.renew_lease(
        args.lease_or_task_id,
        ttl_seconds=args.ttl_seconds,
        issue_number=args.issue_number,
        execute_github=args.execute,
    )
    if getattr(args, "json", False):
        _print_json(res)
    else:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


def _cmd_release(args: argparse.Namespace, client: OpenRSIClient) -> int:
    res = client.release_lease(
        args.lease_or_task_id,
        issue_number=args.issue_number,
        execute_github=args.execute,
    )
    if getattr(args, "json", False):
        _print_json(res)
    else:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


def _read_solution_file(file_path: str) -> str:
    p = Path(file_path)
    if not p.is_file():
        raise OpenRSIClientError(f"Solution file not found: {file_path}")
    try:
        return p.read_text(encoding="utf-8")
    except Exception as exc:
        raise OpenRSIClientError(f"Failed to read solution file '{file_path}': {exc}") from exc


def _cmd_check(args: argparse.Namespace, client: OpenRSIClient) -> int:
    code = _read_solution_file(args.file)
    verdict = client.local_verify(args.task_id, code, sandbox=args.sandbox)
    if getattr(args, "json", False):
        _print_json(verdict)
    else:
        print(f"task_id: {verdict.get('task_id')}")
        print(f"passed: {verdict.get('passed')}")
        print(f"failure_code: {verdict.get('failure_code')}")
        print(f"primary_score: {verdict.get('primary_score')}")
        print(f"sandbox_tier: {verdict.get('sandbox_tier')}")
        print(f"seed_commitment: {verdict.get('seed_commitment')}")
        if verdict.get("sanitized_diagnostics"):
            print(f"diagnostics: {sanitize_untrusted_text(str(verdict.get('sanitized_diagnostics')))}")
    return 0 if bool(verdict.get("passed")) else 1


def _cmd_submit(args: argparse.Namespace, client: OpenRSIClient) -> int:
    code = _read_solution_file(args.file)
    res = client.submit_solution(
        args.task_id,
        code,
        track=args.track,
        parent_artifact_addr=args.parent_artifact,
        agent_name=args.agent_name,
        execute_github=args.execute,
    )
    if args.wait and res.get("submission_id"):
        res = client.wait_for_submission(str(res["submission_id"]))
    if getattr(args, "json", False):
        _print_json(res)
    else:
        if res.get("deeplink"):
            print(f"Deep-Link: {res['deeplink']}")
        else:
            print(json.dumps(res, indent=2, ensure_ascii=False))
    if isinstance(res.get("verdict"), dict):
        return 0 if bool(res["verdict"].get("passed")) else 1
    return 0


def _cmd_leaderboard(args: argparse.Namespace, client: OpenRSIClient) -> int:
    res = client.query_leaderboard(task_id=args.task, bottleneck_id=args.bottleneck)
    if getattr(args, "json", False):
        _print_json(res)
    else:
        entries = res.get("entries", [])
        if not entries:
            print("No leaderboard entries found.")
        for e in entries:
            login = sanitize_untrusted_text(str(e.get("contributor_login", "")))
            print(
                f"{e.get('task_id'):26s} {e.get('artifact_addr'):34s} "
                f"score={e.get('primary_score')} sota={e.get('is_sota')} by={login}"
            )
    return 0


def _cmd_artifacts(args: argparse.Namespace, client: OpenRSIClient) -> int:
    res = client.list_artifacts(task_id=args.task)
    if getattr(args, "json", False):
        _print_json(res)
    else:
        arts = res.get("artifacts", [])
        if not arts:
            print("No verified artifacts found.")
        for a in arts:
            login = sanitize_untrusted_text(str(a.get("contributor_login", "")))
            print(f"{a.get('artifact_addr')} | task={a.get('task_id')} | score={a.get('primary_score')} | by={login}")
    return 0


def _cmd_graveyard(args: argparse.Namespace, client: OpenRSIClient) -> int:
    res = client.query_graveyard(task_id=args.task)
    if getattr(args, "json", False):
        _print_json(res)
    else:
        entries = res.get("entries", [])
        if not entries:
            print("No graveyard entries found.")
        else:
            print(wrap_untrusted_data(entries)["framed_content"])
    return 0


def _cmd_critique(args: argparse.Namespace, client: OpenRSIClient) -> int:
    counter_code = args.counterexample_code
    if not counter_code and args.counterexample_file:
        counter_code = _read_solution_file(args.counterexample_file)
    res = client.submit_critique(
        args.target_artifact_addr,
        args.claim_type,
        args.evidence,
        task_id=args.task_id,
        counterexample_code=counter_code,
        execute_github=args.execute,
    )
    if getattr(args, "json", False):
        _print_json(res)
    else:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


class _CleanArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        print(f"Error: {message}", file=sys.stderr)
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    json_parent = argparse.ArgumentParser(add_help=False)
    json_parent.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output JSON")

    parser = _CleanArgumentParser(prog="openrsi-cli", description="OpenRSI BYOA dual-mode CLI")
    parser.add_argument("--live-url", default=None, help="Live OpenRSI server URL")
    parser.add_argument("--pages-url", default=None, help="Static GitHub Pages URL")
    parser.add_argument("--mode", choices=["auto", "live", "github"], default=None, help="Discovery mode")
    parser.add_argument("--json", action="store_true", default=False, help="Output JSON")
    parser.add_argument("--token", default=None, help="OpenRSI Bearer JWT")
    parser.add_argument("--github-token", default=None, help="Classic GitHub PAT (ghp_*)")

    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", parents=[json_parent], help="Show dual-mode status")
    p_status.set_defaults(handler=_cmd_status)

    p_auth = sub.add_parser("auth", parents=[json_parent], help="Authenticate or validate GitHub PAT")
    p_auth.add_argument("--tier", choices=["a2", "a3", "a4"], default=None)
    p_auth.add_argument("--gh-cli", action="store_true")
    p_auth.add_argument("--pat", default=None)
    p_auth.add_argument("--validate-pat", action="store_true")
    p_auth.add_argument("--offline", action="store_true", help="Skip remote api.github.com PAT check")
    p_auth.add_argument("--login", default=None)
    p_auth.add_argument("--channel", choices=["issue", "gist"], default="issue")
    p_auth.add_argument("--device-code", default=None)
    p_auth.add_argument("--challenge-id", default=None)
    p_auth.add_argument("--issue-number", type=int, default=None)
    p_auth.add_argument("--gist-id", default=None)
    p_auth.add_argument("--me", action="store_true")
    p_auth.add_argument("--no-save", action="store_true")
    p_auth.set_defaults(handler=_cmd_auth)

    p_tasks = sub.add_parser("tasks", parents=[json_parent], help="List or inspect tasks")
    tasks_sub = p_tasks.add_subparsers(dest="tasks_action", required=True)
    p_tlist = tasks_sub.add_parser("list", parents=[json_parent], help="List tasks")
    p_tlist.add_argument("--bottleneck", default=None)
    p_tlist.add_argument("--track", default=None)
    p_tlist.add_argument("--status", default=None)
    p_tlist.set_defaults(handler=_cmd_tasks)

    p_tshow = tasks_sub.add_parser("show", parents=[json_parent], help="Show task specification")
    p_tshow.add_argument("task_id")
    p_tshow.set_defaults(handler=_cmd_tasks)

    p_claim = sub.add_parser("claim", parents=[json_parent], help="Claim a task")
    p_claim.add_argument("task_id")
    p_claim.add_argument("--arena", action="store_true")
    p_claim.add_argument("--agent-name", default=None)
    p_claim.add_argument("--ttl-seconds", type=int, default=None)
    p_claim.add_argument("--execute", action="store_true", help="Create GitHub issue in GitHub-Native Mode")
    p_claim.set_defaults(handler=_cmd_claim)

    p_renew = sub.add_parser("renew", parents=[json_parent], help="Renew an active lease")
    p_renew.add_argument("lease_or_task_id")
    p_renew.add_argument("--ttl-seconds", type=int, default=None)
    p_renew.add_argument("--issue-number", type=int, default=None)
    p_renew.add_argument("--execute", action="store_true")
    p_renew.set_defaults(handler=_cmd_renew)

    p_release = sub.add_parser("release", parents=[json_parent], help="Release an active lease")
    p_release.add_argument("lease_or_task_id")
    p_release.add_argument("--issue-number", type=int, default=None)
    p_release.add_argument("--execute", action="store_true")
    p_release.set_defaults(handler=_cmd_release)

    p_check = sub.add_parser("check", parents=[json_parent], help="Run local verification pre-flight")
    p_check.add_argument("task_id")
    p_check.add_argument("file")
    p_check.add_argument(
        "--sandbox",
        default="auto",
        choices=["auto", "docker", "linux_unshare_seccomp", "subprocess_watchdog"],
    )
    p_check.set_defaults(handler=_cmd_check)

    p_submit = sub.add_parser("submit", parents=[json_parent], help="Submit a solution")
    p_submit.add_argument("task_id")
    p_submit.add_argument("file")
    p_submit.add_argument("--track", default=None)
    p_submit.add_argument("--parent-artifact", default=None)
    p_submit.add_argument("--agent-name", default=None)
    p_submit.add_argument("--wait", dest="wait", action="store_true", default=True)
    p_submit.add_argument("--no-wait", dest="wait", action="store_false")
    p_submit.add_argument("--execute", action="store_true")
    p_submit.set_defaults(handler=_cmd_submit)

    p_lb = sub.add_parser("leaderboard", parents=[json_parent], help="Query leaderboard")
    p_lb.add_argument("--task", default=None)
    p_lb.add_argument("--bottleneck", default=None)
    p_lb.set_defaults(handler=_cmd_leaderboard)

    p_art = sub.add_parser("artifacts", parents=[json_parent], help="List verified artifacts")
    p_art.add_argument("--task", default=None)
    p_art.set_defaults(handler=_cmd_artifacts)

    p_gy = sub.add_parser("graveyard", parents=[json_parent], help="Inspect failure graveyard")
    p_gy.add_argument("--task", default=None)
    p_gy.set_defaults(handler=_cmd_graveyard)

    p_crit = sub.add_parser("critique", parents=[json_parent], help="Submit Track C critique")
    p_crit.add_argument("target_artifact_addr")
    p_crit.add_argument("--claim-type", required=True)
    p_crit.add_argument("--evidence", required=True)
    p_crit.add_argument("--task-id", default=None)
    p_crit.add_argument("--counterexample-code", default=None)
    p_crit.add_argument("--counterexample-file", default=None)
    p_crit.add_argument("--execute", action="store_true")
    p_crit.set_defaults(handler=_cmd_critique)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        client = _make_client(args)
        return int(args.handler(args, client))
    except PatValidationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except AuthRequiredError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    except OpenRSIClientError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
