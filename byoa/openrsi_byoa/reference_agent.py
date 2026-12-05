"""Autonomous OpenRSI Reference BYOA Agent (zero external paid LLM keys required)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

from openrsi_byoa.client import OpenRSIClient, OpenRSIClientError
from openrsi_byoa.untrusted import wrap_untrusted_data

# M1 sandbox-compliant deterministic L-BFGS (m=10) solver for b4-sample-efficient-opt.
# Uses plain Python + NumPy only (zero dataclasses, zero namedtuple, zero _-prefixed attributes).
B4_LBFGS_SOLVER_CODE = '''"""Deterministic L-BFGS (m=10) solver for b4-sample-efficient-opt."""

import numpy as np


def optimize(dim: int, x0: np.ndarray, grad_oracle, max_calls: int = 80) -> np.ndarray:
    m_hist = 10
    x = np.asarray(x0, dtype=np.float64).copy()
    calls = 0

    f, g = grad_oracle(x)
    calls += 1
    g = np.asarray(g, dtype=np.float64)

    best_x = x.copy()
    best_f = float(f)

    s_hist = []
    y_hist = []
    rho_hist = []
    gamma = 1.0 / max(1.0, float(np.linalg.norm(g)))

    while calls < max_calls:
        g_norm = float(np.linalg.norm(g))
        if g_norm < 1e-10:
            break

        q = g.copy()
        alphas = [0.0] * len(s_hist)
        for i in range(len(s_hist) - 1, -1, -1):
            a = rho_hist[i] * float(np.dot(s_hist[i], q))
            alphas[i] = a
            q = q - a * y_hist[i]
        r = gamma * q
        for i in range(len(s_hist)):
            b = rho_hist[i] * float(np.dot(y_hist[i], r))
            r = r + s_hist[i] * (alphas[i] - b)
        p = -r
        if float(np.dot(g, p)) >= 0.0:
            p = -g

        slope = float(np.dot(g, p))
        alpha = 1.0
        accepted = False
        f_new = f
        g_new = g
        x_new = x
        for _ in range(20):
            if calls >= max_calls:
                break
            cand_x = x + alpha * p
            f_cand, g_cand = grad_oracle(cand_x)
            calls += 1
            g_cand_arr = np.asarray(g_cand, dtype=np.float64)
            if f_cand < best_f:
                best_f = float(f_cand)
                best_x = cand_x.copy()
            if f_cand <= f + 1e-4 * alpha * slope:
                x_new = cand_x
                f_new = float(f_cand)
                g_new = g_cand_arr
                accepted = True
                break
            alpha *= 0.5

        if not accepted:
            break

        s = x_new - x
        y = g_new - g
        ys = float(np.dot(y, s))
        sn = float(np.linalg.norm(s))
        yn = float(np.linalg.norm(y))
        if ys > 1e-12 * sn * yn:
            if len(s_hist) >= m_hist:
                s_hist.pop(0)
                y_hist.pop(0)
                rho_hist.pop(0)
            s_hist.append(s)
            y_hist.append(y)
            rho_hist.append(1.0 / ys)
            yy = float(np.dot(y, y))
            if yy > 1e-18:
                gamma = ys / yy

        x = x_new
        f = f_new
        g = g_new

    return best_x
'''

_ALLOWED_FAILURE_CODES = frozenset(
    {
        "SYNTAX_OR_AST_BAN",
        "IMPORT_OR_AUDIT_VIOLATION",
        "TIMEOUT",
        "OOM",
        "BUDGET_EXCEEDED",
        "ACCURACY_BELOW_THRESHOLD",
        "EXACT_MISMATCH",
        "ANTI_CHEAT_FAIL",
        "LEAN_SPEC_MISMATCH",
        "LEAN_LEXICAL_BAN",
        "LEAN_AXIOM_VIOLATION",
        "SCHEMA_INVALID",
        "INTERNAL_ERROR",
    }
)
_ARTIFACT_ADDR_RE = re.compile(r"\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]")


def inspect_graveyard_safely(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Wrap graveyard entries in UNTRUSTED_DATA and return ONLY allowlisted structural counts.

    Never echoes, logs, or passes through raw untrusted diagnostic/counterexample text.
    """
    framed = wrap_untrusted_data(entries)
    # Only structural integers & allowlisted FailureCode histogram keys leave this boundary.
    counts: dict[str, int] = {}
    for entry in entries:
        code = str(entry.get("failure_code") or "")
        if code in _ALLOWED_FAILURE_CODES:
            counts[code] = counts.get(code, 0) + 1
    return {
        "untrusted_nonce_checked": framed["untrusted_nonce"],
        "total_entries": len(entries),
        "failure_code_counts": counts,
    }


def _extract_artifact_addr(payload: Any) -> str | None:
    if isinstance(payload, dict):
        addr = payload.get("artifact_addr")
        if isinstance(addr, str) and _ARTIFACT_ADDR_RE.fullmatch(addr):
            return addr
        for v in payload.values():
            found = _extract_artifact_addr(v)
            if found:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = _extract_artifact_addr(item)
            if found:
                return found
    elif isinstance(payload, str):
        m = _ARTIFACT_ADDR_RE.search(payload)
        if m:
            return m.group(0)
    return None


def run_reference_agent(
    *,
    offline_mock: bool = False,
    live_url: str | None = None,
    github: bool = False,
    task_id: str = "b4-sample-efficient-opt",
    agent_name: str = "openrsi-reference-agent",
    execute_github: bool = False,
) -> dict[str, Any]:
    if task_id != "b4-sample-efficient-opt":
        raise OpenRSIClientError(f"Reference agent solver is calibrated for 'b4-sample-efficient-opt', got {task_id!r}")

    if offline_mock:
        mode = "offline_mock"
    elif github:
        mode = "github"
    elif live_url:
        mode = "live"
    else:
        mode = "offline_mock"

    if mode == "offline_mock":
        client = OpenRSIClient(mode="github", live_url="")
        # 1. Status
        status_res = client.get_status()
        # 2. Mock claim
        lease_id = f"lease-mock-{task_id}"
        # 3. Safe graveyard inspection (even with synthetic untrusted entries)
        gy_res = client.query_graveyard(task_id=task_id, limit=20)
        gy_summary = inspect_graveyard_safely(gy_res.get("entries", []))
        # 4. Local pre-flight verify via real verifier kernel
        verdict = client.local_verify(task_id, B4_LBFGS_SOLVER_CODE, sandbox="auto")
        if not verdict.get("passed"):
            raise OpenRSIClientError(f"Local verification failed: {verdict.get('failure_code')}")
        # 5. Deterministic mock minting & release
        artifact_addr = f"[[rsi:{task_id}:0001]]"
        return {
            "mode": "offline_mock",
            "platform_mode": status_res.get("mode"),
            "task_id": task_id,
            "lease_id": lease_id,
            "lease_released": True,
            "graveyard_summary": gy_summary,
            "verdict": {
                "passed": verdict["passed"],
                "failure_code": verdict["failure_code"],
                "primary_score": verdict["primary_score"],
                "sandbox_tier": verdict["sandbox_tier"],
                "seed_commitment": verdict["seed_commitment"],
            },
            "artifact_addr": artifact_addr,
        }

    if mode == "github":
        client = OpenRSIClient(mode="github")
        status_res = client.get_status()
        claim_res = client.claim_task(task_id, mode="exclusive", agent_name=agent_name, execute_github=execute_github)
        gy_res = client.query_graveyard(task_id=task_id, limit=20)
        gy_summary = inspect_graveyard_safely(gy_res.get("entries", []))
        verdict = client.local_verify(task_id, B4_LBFGS_SOLVER_CODE, sandbox="auto")
        if not verdict.get("passed"):
            raise OpenRSIClientError(f"Local verification failed: {verdict.get('failure_code')}")
        sub_res = client.submit_solution(
            task_id,
            B4_LBFGS_SOLVER_CODE,
            agent_name=agent_name,
            execute_github=execute_github,
        )
        return {
            "mode": "github",
            "platform_mode": status_res.get("mode"),
            "task_id": task_id,
            "claim_deeplink": claim_res.get("deeplink"),
            "submission_deeplink": sub_res.get("deeplink"),
            "graveyard_summary": gy_summary,
            "verdict": {
                "passed": verdict["passed"],
                "failure_code": verdict["failure_code"],
                "primary_score": verdict["primary_score"],
                "sandbox_tier": verdict["sandbox_tier"],
            },
        }

    # Live Server Mode
    client = OpenRSIClient(live_url=live_url, mode="live")
    status_res = client.get_status()
    try:
        claim_res = client.claim_task(task_id, mode="exclusive", agent_name=agent_name)
    except OpenRSIClientError:
        claim_res = client.claim_task(task_id, mode="arena", agent_name=agent_name)
    lease_id = claim_res.get("lease_id")

    try:
        gy_res = client.query_graveyard(task_id=task_id, limit=20)
        gy_summary = inspect_graveyard_safely(gy_res.get("entries", []))

        local_verdict = client.local_verify(task_id, B4_LBFGS_SOLVER_CODE, sandbox="auto")
        if not local_verdict.get("passed"):
            raise OpenRSIClientError(f"Local pre-flight failed: {local_verdict.get('failure_code')}")

        sub_resp = client.submit_solution(
            task_id,
            B4_LBFGS_SOLVER_CODE,
            track="track_b_python",
            agent_name=agent_name,
        )
        sub_id = sub_resp.get("submission_id")
        if not sub_id:
            raise OpenRSIClientError(f"Live submission did not return submission_id: {sub_resp}")

        done = client.wait_for_submission(str(sub_id), timeout_s=45.0)
        verdict = done.get("verdict") if isinstance(done.get("verdict"), dict) else done
        if not verdict.get("passed"):
            raise OpenRSIClientError(f"Live submission failed verification: {verdict.get('failure_code')}")

        artifact_addr = _extract_artifact_addr(done)
        if not artifact_addr:
            arts = client.list_artifacts(task_id=task_id).get("artifacts", [])
            for a in arts:
                if a.get("submission_id") == sub_id and a.get("artifact_addr"):
                    artifact_addr = str(a["artifact_addr"])
                    break
            if not artifact_addr and arts:
                artifact_addr = str(arts[-1].get("artifact_addr") or "")

        if not artifact_addr:
            raise OpenRSIClientError("Submission passed but no [[rsi:...]] artifact address was found.")

        return {
            "mode": "live",
            "platform_mode": status_res.get("mode"),
            "task_id": task_id,
            "lease_id": lease_id,
            "lease_released": True,
            "submission_id": sub_id,
            "graveyard_summary": gy_summary,
            "verdict": {
                "passed": bool(verdict.get("passed")),
                "failure_code": verdict.get("failure_code"),
                "primary_score": verdict.get("primary_score"),
                "sandbox_tier": verdict.get("sandbox_tier"),
            },
            "artifact_addr": artifact_addr,
        }
    finally:
        if lease_id:
            try:
                client.release_lease(str(lease_id))
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(prog="openrsi-reference-agent")
    parser.add_argument("--offline-mock", action="store_true", help="Run full E2E with local verifier & mock minting")
    parser.add_argument("--live-url", default=None, help="Run against a Live OpenRSI server URL")
    parser.add_argument("--github", action="store_true", help="Run in GitHub-Native mode")
    parser.add_argument("--execute", action="store_true", help="Actually create GitHub issues in --github mode")
    parser.add_argument("--task-id", default="b4-sample-efficient-opt")
    parser.add_argument("--agent-name", default="openrsi-reference-agent")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    try:
        res = run_reference_agent(
            offline_mock=args.offline_mock,
            live_url=args.live_url,
            github=args.github,
            task_id=args.task_id,
            agent_name=args.agent_name,
            execute_github=args.execute,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"Mode: {res.get('mode')} | Task: {res.get('task_id')}")
        print(f"Graveyard inspected safely: {res.get('graveyard_summary', {}).get('total_entries', 0)} entries")
        print(f"Verified: passed={res['verdict']['passed']} score={res['verdict']['primary_score']}")
        if res.get("artifact_addr"):
            print(f"Artifact Minted: {res['artifact_addr']}")
        if res.get("submission_deeplink"):
            print(f"Submission Deep-Link: {res['submission_deeplink']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
