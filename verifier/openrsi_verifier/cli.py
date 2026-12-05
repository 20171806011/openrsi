"""CLI entrypoint for OpenRSI verifier kernel."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import numpy as np

from openrsi_verifier.engine import verify_submission
from openrsi_verifier.ipc import run_split_process
from openrsi_verifier.models import SubmissionEnvelope
from openrsi_verifier.sandbox import SandboxError, ast_static_check, detect_sandbox_tier
from openrsi_verifier.tasks.registry import list_task_specs


def _cmd_verify(args: argparse.Namespace) -> int:
    env_path = Path(args.envelope)
    out_path = Path(args.out)
    try:
        raw_text = env_path.read_text(encoding="utf-8")
        envelope = SubmissionEnvelope.model_validate_json(raw_text)
    except Exception as exc:
        print(f"Invalid SubmissionEnvelope: {exc}", file=sys.stderr)
        return 2

    hmac_secret = os.environ.get(args.hmac_secret_env) if args.hmac_secret_env else None
    try:
        verdict = verify_submission(
            envelope,
            sandbox=args.sandbox,
            hmac_secret=hmac_secret,
        )
    except Exception as exc:
        print(f"Verification infrastructure failure: {exc}", file=sys.stderr)
        return 3

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(verdict.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return 0


def _cmd_list_tasks(args: argparse.Namespace) -> int:
    specs = list_task_specs()
    if args.json:
        payload = [s.model_dump(mode="json") for s in specs]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for s in specs:
            print(f"{s.task_id:28s} {s.bottleneck_id} {s.track:15s} threshold={s.metrics.pass_threshold}")
    return 0


def _cmd_self_test(args: argparse.Namespace) -> int:
    checks: list[dict[str, Any]] = []

    tier = detect_sandbox_tier(args.sandbox)
    checks.append({"check": "sandbox_tier", "tier": tier, "ok": True})

    # 1. Verify AST static check blocks imports and dunder gadgets
    ast_blocked_import = False
    try:
        ast_static_check("import os\ndef f(): return os.getcwd()")
    except SandboxError as exc:
        ast_blocked_import = exc.failure_code == "IMPORT_OR_AUDIT_VIOLATION"
    checks.append({"check": "ast_block_import_os", "ok": ast_blocked_import})

    ast_blocked_dunder = False
    try:
        ast_static_check("def f(): return ().__class__.__bases__[0].__subclasses__()")
    except SandboxError as exc:
        ast_blocked_dunder = exc.failure_code == "SYNTAX_OR_AST_BAN"
    checks.append({"check": "ast_block_dunder", "ok": ast_blocked_dunder})

    # 2. Verify split-process IPC with noisy print() + ndarray
    test_code = """
import numpy as np

def step_a(arr):
    print("noisy stdout must not corrupt binary IPC!")
    return (arr * 2.0).astype(np.float32).tobytes()

def step_b(payload, q):
    print("noisy stdout in step_b!")
    arr = np.frombuffer(payload, dtype=np.float32)
    return float(np.dot(arr, q))
"""
    arr = np.array([1.0, 2.0, 3.0], dtype=np.float32)
    q = np.array([4.0, 5.0, 6.0], dtype=np.float32)
    payload, out_val, _, _ = run_split_process(
        code=test_code,
        step_a_fn="step_a",
        step_a_args=(arr,),
        step_b_fn="step_b",
        make_step_b_args=lambda p: (p, q),
        max_payload_bytes=64,
        sandbox_tier=tier,
        timeout_s=15.0,
    )
    split_ok = len(payload) == 12 and abs(float(out_val) - 64.0) < 1e-5
    checks.append({"check": "split_process_ipc_noisy_stdout", "ok": split_ok, "out": out_val})

    # 3. Verify all 10 tasks registered
    specs = list_task_specs()
    tasks_ok = len(specs) == 10
    checks.append({"check": "task_registry_10", "count": len(specs), "ok": tasks_ok})

    all_ok = all(bool(c["ok"]) for c in checks)
    print(json.dumps({"ok": all_ok, "checks": checks}, indent=2, ensure_ascii=False))
    return 0 if all_ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="openrsi-verifier")
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify a SubmissionEnvelope JSON")
    p_verify.add_argument("--envelope", required=True, help="Path to submission envelope JSON")
    p_verify.add_argument("--out", required=True, help="Output path for verdict JSON")
    p_verify.add_argument(
        "--sandbox",
        default="auto",
        choices=["auto", "docker", "linux_unshare_seccomp", "subprocess_watchdog"],
    )
    p_verify.add_argument("--hmac-secret-env", default="OPENRSI_HMAC_SECRET")
    p_verify.set_defaults(func=_cmd_verify)

    p_list = sub.add_parser("list-tasks", help="List all registered OpenRSI tasks")
    p_list.add_argument("--json", action="store_true", help="Output full TaskSpec JSON array")
    p_list.set_defaults(func=_cmd_list_tasks)

    p_self = sub.add_parser("self-test", help="Run kernel & sandbox self-test")
    p_self.add_argument(
        "--sandbox",
        default="auto",
        choices=["auto", "docker", "linux_unshare_seccomp", "subprocess_watchdog"],
    )
    p_self.set_defaults(func=_cmd_self_test)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
