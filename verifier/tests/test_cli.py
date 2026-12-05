"""CLI tests for openrsi-verifier (list-tasks, self-test, verify)."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from openrsi_verifier.baselines import get_baseline_code
from openrsi_verifier.cli import main
from openrsi_verifier.models import SubmissionEnvelope

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_cli_list_tasks(capsys) -> None:
    rc = main(["list-tasks", "--json"])
    assert rc == 0
    captured = capsys.readouterr()
    items = json.loads(captured.out)
    assert len(items) == 10
    task_ids = {item["task_id"] for item in items}
    assert "b1-kv-quant-2bit" in task_ids
    assert "b1-theory-error-bound-lean" in task_ids
    assert "b6-low-rank-tensor" in task_ids


def test_cli_self_test(capsys) -> None:
    rc = main(["self-test", "--sandbox", "subprocess_watchdog"])
    assert rc == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["ok"] is True


def test_cli_verify_roundtrip(tmp_path: Path) -> None:
    code = get_baseline_code("b6-low-rank-tensor")
    env = SubmissionEnvelope.from_code(
        submission_id="cli-test-b6",
        task_id="b6-low-rank-tensor",
        track="track_a_exact",
        code=code,
    )
    env_path = tmp_path / "envelope.json"
    out_path = tmp_path / "verdict.json"
    env_path.write_text(env.model_dump_json(indent=2), encoding="utf-8")

    rc = main(
        [
            "verify",
            "--envelope",
            str(env_path),
            "--out",
            str(out_path),
            "--sandbox",
            "subprocess_watchdog",
        ]
    )
    assert rc == 0
    verdict_data = json.loads(out_path.read_text(encoding="utf-8"))
    verdict_schema = json.loads(
        (REPO_ROOT / "schemas" / "verdict.v1.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(instance=verdict_data, schema=verdict_schema)
    assert verdict_data["passed"] is True
    assert verdict_data["failure_code"] == "NONE"
    assert verdict_data["primary_score"] == 119.0
