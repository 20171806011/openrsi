"""Validate config.json, all 9 data/*.json files, and registry/* against canonical JSON Schemas."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

_ROOT_FOR_IMPORT = str(Path(__file__).resolve().parent.parent)
if _ROOT_FOR_IMPORT not in sys.path:
    sys.path.insert(0, _ROOT_FOR_IMPORT)

from scripts.ci.common import read_json

LEDGER_FILES = (
    "status.json",
    "bottlenecks.json",
    "dag.json",
    "tasks.json",
    "leases.json",
    "leaderboard.json",
    "artifacts.json",
    "graveyard.json",
    "submissions_recent.json",
)


def _resolve_root(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    env_root = os.environ.get("OPENRSI_REPO_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    cwd = Path.cwd().resolve()
    if (cwd / "data").is_dir() and (cwd / "schemas").is_dir():
        return cwd
    return Path(__file__).resolve().parent.parent


def validate_all(root: Path) -> list[str]:
    errors: list[str] = []

    cfg_schema_p = root / "schemas" / "config.schema.json"
    ledger_schema_p = root / "schemas" / "ledger.schema.json"
    verdict_schema_p = root / "schemas" / "verdict.v1.schema.json"
    if not cfg_schema_p.is_file() or not ledger_schema_p.is_file():
        return ["Missing schemas/config.schema.json or schemas/ledger.schema.json"]

    cfg_schema = read_json(cfg_schema_p, strict_finite=True)
    ledger_schema = read_json(ledger_schema_p, strict_finite=True)
    verdict_schema = read_json(verdict_schema_p, strict_finite=True) if verdict_schema_p.is_file() else None

    # 1. config.json
    cfg_p = root / "config.json"
    if not cfg_p.is_file():
        errors.append("Missing config.json")
    else:
        try:
            cfg = read_json(cfg_p, strict_finite=True)
            Draft202012Validator(cfg_schema, format_checker=FormatChecker()).validate(cfg)
        except Exception as exc:
            errors.append(f"config.json schema error: {exc}")

    # 2. All 9 data/*.json + combined snapshot
    ledger_validator = Draft202012Validator(ledger_schema, format_checker=FormatChecker())
    snapshot: dict[str, Any] = {}
    for fname in LEDGER_FILES:
        fpath = root / "data" / fname
        if not fpath.is_file():
            errors.append(f"Missing data/{fname}")
            continue
        try:
            doc = read_json(fpath, strict_finite=True)
            ledger_validator.validate(doc)
            snapshot[fname.removesuffix(".json")] = doc
        except Exception as exc:
            errors.append(f"data/{fname} validation error: {exc}")

    if len(snapshot) == len(LEDGER_FILES):
        try:
            ledger_validator.validate(snapshot)
        except Exception as exc:
            errors.append(f"Combined ledger snapshot validation error: {exc}")

        # 3. Cross-file referential integrity
        status = snapshot["status"]
        bottlenecks = snapshot["bottlenecks"]["bottlenecks"]
        dag = snapshot["dag"]
        tasks = snapshot["tasks"]["tasks"]
        leases = snapshot["leases"]["leases"]
        leaderboard = snapshot["leaderboard"]["entries"]
        artifacts = snapshot["artifacts"]["artifacts"]
        graveyard = snapshot["graveyard"]["entries"]
        recent = snapshot["submissions_recent"]["submissions"]

        task_ids = {t["task_id"] for t in tasks}
        if len(task_ids) != len(tasks):
            errors.append("Duplicate task_id in data/tasks.json")

        bn_ids = {b["id"] for b in bottlenecks}
        if bn_ids != {"B1", "B2", "B3", "B4", "B5", "B6"}:
            errors.append(f"bottlenecks.json must cover B1..B6, got {sorted(bn_ids)}")
        b1 = next((b for b in bottlenecks if b["id"] == "B1"), None)
        if not b1 or b1.get("spearhead") is not True:
            errors.append("B1 must have spearhead: true")

        node_ids = {n["id"] for n in dag["nodes"]}
        for edge in dag["edges"]:
            if edge["source"] not in node_ids or edge["target"] not in node_ids:
                errors.append(f"Dangling DAG edge: {edge}")

        if not any(
            {e["source"], e["target"]} == {"b1-theory-error-bound", "b1-theory-error-bound-lean"}
            and e["relation"] == "companion"
            for e in dag["edges"]
        ):
            errors.append("Missing companion DAG edge between b1-theory-error-bound and b1-theory-error-bound-lean")

        art_addrs = {a["artifact_addr"] for a in artifacts}
        for art in artifacts:
            reg_p = root / art["registry_path"]
            if not reg_p.is_file():
                errors.append(f"Missing registry artifact file: {art['registry_path']}")
            if art["task_id"] not in task_ids:
                errors.append(f"Artifact {art['artifact_addr']} references unknown task {art['task_id']}")

        for row in leaderboard:
            if row["artifact_addr"] not in art_addrs:
                errors.append(f"Leaderboard entry references missing artifact {row['artifact_addr']}")
            if row["task_id"] not in task_ids:
                errors.append(f"Leaderboard entry references unknown task {row['task_id']}")

        for lease in leases:
            if lease["task_id"] not in task_ids:
                errors.append(f"Lease {lease['lease_id']} references unknown task {lease['task_id']}")

        if len(recent) > 100:
            errors.append(f"submissions_recent.json exceeds 100 items ({len(recent)})")

        gy_raw = (root / "data" / "graveyard.json").read_text(encoding="utf-8")
        gy_low = gy_raw.lower()
        if (
            "<script" in gy_low
            or "javascript:" in gy_low
            or "vbscript:" in gy_low
            or re.search(r"untrusted\s*_\s*data", gy_low)
        ):
            errors.append("graveyard.json contains unsanitized XSS or delimiter tokens")

        counts = status["counts"]
        if counts["bottlenecks"] != len(bottlenecks):
            errors.append("status.counts.bottlenecks mismatch")
        if counts["tasks_total"] != len(tasks):
            errors.append("status.counts.tasks_total mismatch")
        if counts["tasks_open"] != sum(1 for t in tasks if t["status"] == "open"):
            errors.append("status.counts.tasks_open mismatch")
        if counts["active_leases"] != sum(1 for l in leases if l["status"] == "active"):
            errors.append("status.counts.active_leases mismatch")
        if counts["verified_artifacts"] != len(artifacts):
            errors.append("status.counts.verified_artifacts mismatch")
        if counts["graveyard_entries"] != len(graveyard):
            errors.append("status.counts.graveyard_entries mismatch")
        critiques_dir = root / "registry" / "critiques"
        critique_count = len(list(critiques_dir.glob("*.json"))) if critiques_dir.is_dir() else 0
        if counts["critiques"] != critique_count:
            errors.append("status.counts.critiques mismatch")

    # 4. Registry SHA-256 locks and verdict bundles
    specs_dir = root / "registry" / "specs"
    if specs_dir.is_dir():
        for sf in specs_dir.rglob("*.sha256"):
            target = sf.with_name(sf.name.removesuffix(".sha256"))
            if not target.is_file():
                errors.append(f"Missing spec lock target: {target}")
                continue
            expected = sf.read_text(encoding="utf-8").strip().split()[0].lower()
            actual = hashlib.sha256(target.read_bytes()).hexdigest().lower()
            if actual != expected:
                errors.append(f"SHA-256 lock mismatch for {target}: {actual} != {expected}")

    if verdict_schema is not None:
        v_validator = Draft202012Validator(verdict_schema, format_checker=FormatChecker())
        sub_reg_dir = root / "registry" / "submissions"
        if sub_reg_dir.is_dir():
            for sp in sub_reg_dir.glob("*.json"):
                try:
                    rec = read_json(sp, strict_finite=True)
                    if isinstance(rec, dict) and isinstance(rec.get("verdict"), dict):
                        v_validator.validate(rec["verdict"])
                except Exception as exc:
                    errors.append(f"Invalid registry submission {sp.name}: {exc}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate OpenRSI config, ledger, and registry schemas")
    parser.add_argument("--root", default=None, help="Optional repository root path")
    args = parser.parse_args(argv)

    root = _resolve_root(args.root)
    errors = validate_all(root)
    if errors:
        for err in errors:
            print(f"SCHEMA FAIL: {err}", file=sys.stderr)
        return 1
    print("Schema & ledger integrity validation PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
