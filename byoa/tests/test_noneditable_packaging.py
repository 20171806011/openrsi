"""Regression tests for non-editable Dockerfile.agent packaging and cwd config/data resolution."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from openrsi_byoa import mcp_server
from openrsi_byoa.mcp_server import create_mcp_server

BYOA_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BYOA_DIR.parent


def test_read_join_txt_falls_back_to_importlib_resources(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    monkeypatch.setattr(mcp_server, "BYOA_DIR", empty_dir)
    monkeypatch.setattr(mcp_server, "REPO_ROOT", empty_dir)
    monkeypatch.chdir(empty_dir)

    srv = create_mcp_server()
    contents = asyncio.run(srv.read_resource("openrsi://join"))
    text = contents[0].content if hasattr(contents[0], "content") else contents[0].text
    assert text == (BYOA_DIR / "join.txt").read_text(encoding="utf-8")


def test_noneditable_target_install_isolated_workspace_and_cwd_resolution(tmp_path: Path) -> None:
    site_dir = tmp_path / "site_packages"
    site_dir.mkdir()
    install_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-build-isolation",
            "--no-deps",
            "--target",
            str(site_dir),
            str(REPO_ROOT / "verifier"),
            str(BYOA_DIR),
        ],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert install_proc.returncode == 0, install_proc.stdout + install_proc.stderr

    # 1. Isolated empty workspace (like Dockerfile.agent WORKDIR /workspace)
    isolated_ws = tmp_path / "isolated_workspace"
    isolated_ws.mkdir()

    env = {
        **os.environ,
        "PYTHONUTF8": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "PYTHONPATH": str(site_dir),
    }
    # Ensure OPENRSI_DATA_DIR / OPENRSI_CONFIG_PATH are not leaking from parent env
    env.pop("OPENRSI_DATA_DIR", None)
    env.pop("OPENRSI_CONFIG_PATH", None)
    env.pop("OPENRSI_LIVE_URL", None)

    # 1a. CLI status & tasks list in non-editable mode
    cli_status = subprocess.run(
        [sys.executable, "-m", "openrsi_byoa.cli", "status", "--json"],
        cwd=str(isolated_ws),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert cli_status.returncode == 0, cli_status.stdout + cli_status.stderr
    assert json.loads(cli_status.stdout)["mode"] == "github_native"

    # 1b. Reference agent --offline-mock in non-editable mode
    ref_proc = subprocess.run(
        [sys.executable, "-m", "openrsi_byoa.reference_agent", "--offline-mock"],
        cwd=str(isolated_ws),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
    )
    assert ref_proc.returncode == 0, ref_proc.stdout + ref_proc.stderr
    assert "[[rsi:b4-sample-efficient-opt:0001]]" in ref_proc.stdout

    # 1c. Real stdio MCP handshake reading openrsi://join from site-packages without repo checkout
    async def _check_stdio_join() -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "openrsi_byoa.mcp_server"],
            env=env,
            cwd=str(isolated_ws),
        )
        async with stdio_client(params) as (r_stream, w_stream):
            async with ClientSession(r_stream, w_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                resources = await session.list_resources()
                assert len(tools.tools) == 12
                assert len(resources.resources) == 4
                join_res = await session.read_resource("openrsi://join")
                assert join_res.contents[0].text == (BYOA_DIR / "join.txt").read_text(encoding="utf-8")

    asyncio.run(_check_stdio_join())

    # 2. Workspace with custom config.json and data/tasks.json -> non-editable install honors cwd!
    custom_ws = tmp_path / "custom_workspace"
    (custom_ws / "data").mkdir(parents=True)
    (custom_ws / "config.json").write_text(
        json.dumps(
            {
                "live_api_url": "http://127.0.0.1:59999",
                "repo_owner": "custom_owner",
                "repo_name": "custom_repo",
            }
        ),
        encoding="utf-8",
    )
    (custom_ws / "data" / "tasks.json").write_text(
        json.dumps(
            {
                "schema_version": "openrsi.tasks.v1",
                "updated_at": "2026-12-03T00:00:00Z",
                "tasks": [
                    {
                        "task_id": "custom-cwd-task",
                        "bottleneck_id": "B1",
                        "track": "track_b_python",
                        "status": "open",
                        "title": "Loaded From CWD",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    probe_code = (
        "import json; from openrsi_byoa.client import OpenRSIClient; "
        "c = OpenRSIClient(mode='github'); "
        "print(json.dumps({'live_url': c.live_url, 'owner': c.repo_owner, 'tasks': [t['task_id'] for t in c.list_tasks()['tasks']]}))"
    )
    cwd_probe = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=str(custom_ws),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert cwd_probe.returncode == 0, cwd_probe.stdout + cwd_probe.stderr
    parsed_probe: dict[str, Any] = json.loads(cwd_probe.stdout)
    assert parsed_probe["live_url"] == "http://127.0.0.1:59999"
    assert parsed_probe["owner"] == "custom_owner"
    assert parsed_probe["tasks"] == ["custom-cwd-task"]
