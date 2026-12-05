"""Static security and invariant auditor for OpenRSI GitHub workflows and issue forms."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Any

import yaml

_ROOT_FOR_IMPORT = str(Path(__file__).resolve().parent.parent)
if _ROOT_FOR_IMPORT not in sys.path:
    sys.path.insert(0, _ROOT_FOR_IMPORT)

REQUIRED_WORKFLOWS = (
    "openrsi-desk-ops.yml",
    "openrsi-verify-submission.yml",
    "openrsi-verify-lean4.yml",
    "openrsi-lease-janitor.yml",
    "pages.yml",
    "ci-tests.yml",
)

LEDGER_MUTATING_WORKFLOWS = (
    "openrsi-desk-ops.yml",
    "openrsi-verify-submission.yml",
    "openrsi-verify-lean4.yml",
    "openrsi-lease-janitor.yml",
)

HARDENED_DOCKER_FLAGS = (
    "--network=none",
    "--read-only",
    "--tmpfs /tmp:rw,noexec,nosuid,size=64m",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    "--pids-limit=32",
    "--memory=512m",
    "--cpus=1.0",
    "--user 65534:65534",
    "openrsi-sandbox:py312",
)

FORBIDDEN_RUN_INTERPOLATION_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.|github\.head_ref|inputs\.)"
)
_ALLOWED_ZERO_MATHLIB_RE = re.compile(
    r"\b(?:zero|no|without)[\s_-]+mathlib\b|\bmathlib[\s_-]+free\b",
    re.IGNORECASE,
)


def _strip_shell_comment(line: str) -> str:
    """Return the non-comment prefix of a shell line, respecting quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _has_disallowed_mathlib_label(text: Any) -> bool:
    """Allow descriptive labels like '(zero Mathlib)' or 'zero-Mathlib', reject unqualified 'Mathlib'."""
    if not isinstance(text, str) or "mathlib" not in text.lower():
        return False
    stripped = _ALLOWED_ZERO_MATHLIB_RE.sub("", text)
    return "mathlib" in stripped.lower()


def _audit_lean4_zero_mathlib(lean_doc: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    if _has_disallowed_mathlib_label(lean_doc.get("name")):
        errs.append("openrsi-verify-lean4.yml: workflow name references Mathlib without zero/no-Mathlib qualifier")
    top_other = {k: v for k, v in lean_doc.items() if k not in ("name", "jobs")}
    if top_other and "mathlib" in yaml.safe_dump(top_other).lower():
        errs.append("openrsi-verify-lean4.yml: Mathlib usage is forbidden in workflow configuration")

    jobs = lean_doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        return errs
    for job_id, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue
        if _has_disallowed_mathlib_label(job_def.get("name")):
            errs.append(f"openrsi-verify-lean4.yml:{job_id}: job name references Mathlib without zero/no-Mathlib qualifier")
        job_other = {k: v for k, v in job_def.items() if k not in ("name", "steps")}
        if job_other and "mathlib" in yaml.safe_dump(job_other).lower():
            errs.append(f"openrsi-verify-lean4.yml:{job_id}: Mathlib usage is forbidden in job configuration")
        for idx, step in enumerate(job_def.get("steps") or []):
            if not isinstance(step, dict):
                continue
            if _has_disallowed_mathlib_label(step.get("name")):
                errs.append(
                    f"openrsi-verify-lean4.yml:{job_id}[{idx}]: step name references Mathlib without zero/no-Mathlib qualifier"
                )
            step_other = {k: v for k, v in step.items() if k not in ("name", "run")}
            if step_other and "mathlib" in yaml.safe_dump(step_other).lower():
                errs.append(
                    f"openrsi-verify-lean4.yml:{job_id}[{idx}]: Mathlib reference forbidden in step config"
                )
            run_cmd = step.get("run")
            if isinstance(run_cmd, str) and run_cmd:
                for line in run_cmd.splitlines():
                    cmd_part = _strip_shell_comment(line)
                    if cmd_part.strip() and "mathlib" in cmd_part.lower():
                        errs.append(
                            f"openrsi-verify-lean4.yml:{job_id}[{idx}]: Mathlib usage is forbidden in run: command"
                        )
                        break
    return errs


def _resolve_root(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    env_root = os.environ.get("OPENRSI_REPO_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    cwd = Path.cwd().resolve()
    if (cwd / ".github" / "workflows").is_dir():
        return cwd
    return Path(__file__).resolve().parent.parent


def audit_workflows(root: Path) -> list[str]:
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return [f"Missing workflows directory: {wf_dir}"]

    for name in REQUIRED_WORKFLOWS:
        if not (wf_dir / name).is_file():
            errors.append(f"Missing required workflow: {name}")

    issue_tpl_dir = root / ".github" / "ISSUE_TEMPLATE"
    if not (issue_tpl_dir / "config.yml").is_file():
        errors.append("Missing .github/ISSUE_TEMPLATE/config.yml")
    else:
        cfg = yaml.safe_load((issue_tpl_dir / "config.yml").read_text(encoding="utf-8"))
        if not isinstance(cfg, dict) or cfg.get("blank_issues_enabled") is not False:
            errors.append(".github/ISSUE_TEMPLATE/config.yml must set blank_issues_enabled: false")

    for wf_path in sorted(wf_dir.glob("*.yml")):
        raw = wf_path.read_text(encoding="utf-8")
        if "pull_request_target" in raw:
            errors.append(f"{wf_path.name}: forbidden 'pull_request_target' found")

        try:
            doc = yaml.safe_load(raw)
        except Exception as exc:
            errors.append(f"{wf_path.name}: invalid YAML: {exc}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"{wf_path.name}: workflow YAML must parse to a mapping")
            continue

        jobs = doc.get("jobs") or {}
        if not isinstance(jobs, dict) or not jobs:
            errors.append(f"{wf_path.name}: missing jobs")
            continue

        for job_id, job_def in jobs.items():
            if not isinstance(job_def, dict):
                continue
            steps = job_def.get("steps") or []
            for idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue
                run_cmd = step.get("run", "")
                if isinstance(run_cmd, str) and run_cmd:
                    for match in FORBIDDEN_RUN_INTERPOLATION_RE.finditer(run_cmd):
                        errors.append(
                            f"{wf_path.name}:{job_id}[{idx}]: forbidden GitHub expression interpolation {match.group(0)!r} in run:"
                        )

            if job_id in ("sandbox_verify", "sandbox_verify_lean4"):
                if job_def.get("permissions") != {}:
                    errors.append(f"{wf_path.name}:{job_id}: permissions must be empty {{}}")
                job_yaml = yaml.safe_dump(job_def)
                if "secrets." in job_yaml:
                    errors.append(f"{wf_path.name}:{job_id}: secrets.* reference forbidden in sandbox job")
                for idx, step in enumerate(steps):
                    if isinstance(step, dict) and "upload-artifact" in str(step.get("uses", "")):
                        with_cfg = step.get("with") or {}
                        if with_cfg.get("retention-days") != 1:
                            errors.append(
                                f"{wf_path.name}:{job_id}[{idx}]: upload-artifact must set retention-days: 1"
                            )

        if wf_path.name in LEDGER_MUTATING_WORKFLOWS:
            top_conc = doc.get("concurrency")
            job_concs = [
                j.get("concurrency")
                for j in jobs.values()
                if isinstance(j, dict) and j.get("concurrency") is not None
            ]
            concs = ([top_conc] if top_conc else []) + job_concs
            has_ledger_conc = any(
                isinstance(c, dict)
                and c.get("group") == "openrsi-ledger"
                and c.get("cancel-in-progress") is False
                for c in concs
            )
            if not has_ledger_conc:
                errors.append(
                    f"{wf_path.name}: must declare concurrency {{group: openrsi-ledger, cancel-in-progress: false}}"
                )

    sub_wf = wf_dir / "openrsi-verify-submission.yml"
    if sub_wf.is_file():
        sub_raw = sub_wf.read_text(encoding="utf-8")
        for flag in HARDENED_DOCKER_FLAGS:
            if flag not in sub_raw:
                errors.append(f"openrsi-verify-submission.yml: missing hardened Docker flag {flag!r}")

    lean_wf = wf_dir / "openrsi-verify-lean4.yml"
    if lean_wf.is_file():
        lean_raw = lean_wf.read_text(encoding="utf-8")
        if "v4.36.0" not in lean_raw:
            errors.append("openrsi-verify-lean4.yml: must pin Lean v4.36.0")
        try:
            lean_doc = yaml.safe_load(lean_raw)
        except Exception:
            lean_doc = None
        if isinstance(lean_doc, dict):
            errors.extend(_audit_lean4_zero_mathlib(lean_doc))

    pages_wf = wf_dir / "pages.yml"
    if pages_wf.is_file():
        pages_raw = pages_wf.read_text(encoding="utf-8")
        pages_doc = yaml.safe_load(pages_raw)
        on_section = pages_doc.get("on") or pages_doc.get(True) or {}
        if "workflow_call" not in on_section or "workflow_dispatch" not in on_section:
            errors.append("pages.yml: must support workflow_call and workflow_dispatch")
        if "deploy-pages" not in pages_raw:
            errors.append("pages.yml: must use actions/deploy-pages")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit OpenRSI GitHub Actions workflows")
    parser.add_argument("--root", default=None, help="Optional repository root path")
    args = parser.parse_args(argv)

    root = _resolve_root(args.root)
    errors = audit_workflows(root)
    if errors:
        for err in errors:
            print(f"AUDIT FAIL: {err}", file=sys.stderr)
        return 1
    print(f"Workflow security audit PASSED ({len(REQUIRED_WORKFLOWS)} workflows verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
