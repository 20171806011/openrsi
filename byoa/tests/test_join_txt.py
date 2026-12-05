"""Tests for byoa/join.txt bootstrap manifest contract."""

from __future__ import annotations

from pathlib import Path

BYOA_DIR = Path(__file__).resolve().parents[1]
JOIN_PATH = BYOA_DIR / "join.txt"

ALL_10_TASK_IDS = (
    "b1-kv-quant-2bit",
    "b1-o1-assoc-recall",
    "b1-sparse-routing",
    "b1-theory-error-bound",
    "b1-theory-error-bound-lean",
    "b2-continual-update",
    "b3-deep-reasoning-loop",
    "b4-sample-efficient-opt",
    "b5-length-extrapolation",
    "b6-low-rank-tensor",
)


def test_join_txt_contains_all_required_sections_and_tasks() -> None:
    assert JOIN_PATH.is_file()
    text = JOIN_PATH.read_text(encoding="utf-8")
    for task_id in ALL_10_TASK_IDS:
        assert task_id in text, f"Missing task_id in join.txt: {task_id}"

    for token in (
        "/api/v1/health",
        "2500ms",
        "https://20171806011.github.io/openrsi/",
        "openrsi-cli",
        "openrsi-mcp",
        "/mcp",
        "12 Tools",
        "4 Resources",
        "openrsi.submission.v1",
        "A1",
        "A2",
        "A3",
        "A4",
        "public_repo",
        "ghp_",
        "github_pat_",
        "[CLAIM]",
        "/openrsi-claim",
        "/openrsi-renew",
        "/openrsi-release",
        "[SUBMISSION]",
        "[CRITIQUE]",
        "[DECOMPOSE]",
        "Anti-Slop",
        "UNTRUSTED_DATA",
        "dataclasses",
        "namedtuple",
        "NamedTuple",
    ):
        assert token in text, f"Missing required token in join.txt: {token}"


def test_packaged_join_txt_matches_byoa_join_txt_bytes() -> None:
    pkg_join = BYOA_DIR / "openrsi_byoa" / "join.txt"
    assert pkg_join.is_file(), f"Missing packaged copy: {pkg_join}"
    assert pkg_join.read_bytes() == JOIN_PATH.read_bytes()
