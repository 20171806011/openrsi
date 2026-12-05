"""Windows-safe fixtures for OpenRSI backend tests (isolated SQLite WAL, mock GitHub server)."""

from __future__ import annotations

import base64
import gc
import hashlib
import json
import os
import threading
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from openrsi_backend.config import Settings
from openrsi_backend.main import create_app


def cleanup_sqlite_wal_files(db_path: Path) -> None:
    """Remove SQLite DB and WAL sidecar files with bounded Windows retry."""
    gc.collect()
    for suffix in ("", "-wal", "-shm", "-journal"):
        target = Path(f"{db_path}{suffix}")
        for attempt in range(15):
            if not target.exists():
                break
            try:
                target.unlink()
                break
            except PermissionError:
                if attempt == 14:
                    raise
                gc.collect()
                time.sleep(0.05)


class MockGitHubState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.tokens: dict[str, dict[str, Any]] = {}
        self.oauth_codes: dict[str, dict[str, Any]] = {}
        self.device_codes: dict[str, dict[str, Any]] = {}
        self.issue_comments: list[dict[str, Any]] = []
        self.gists: dict[str, dict[str, Any]] = {}

    def register_token(self, token: str, github_id: int, login: str) -> None:
        with self.lock:
            self.tokens[token] = {
                "id": github_id,
                "login": login,
                "avatar_url": f"https://avatars.githubusercontent.com/u/{github_id}",
            }

    def register_oauth_code(self, code: str, token: str, code_challenge: str | None = None) -> None:
        with self.lock:
            self.oauth_codes[code] = {"token": token, "code_challenge": code_challenge}

    def authorize_device_code(self, device_code: str, token: str) -> None:
        with self.lock:
            entry = self.device_codes.setdefault(device_code, {"authorized": False, "token": token})
            entry["authorized"] = True
            entry["token"] = token

    def add_issue_comment(
        self,
        *,
        github_id: int,
        login: str,
        body: str,
        created_at: str | None = None,
        issue_number: int = 1,
    ) -> dict[str, Any]:
        with self.lock:
            item = {
                "id": len(self.issue_comments) + 1,
                "issue_number": issue_number,
                "user": {"id": github_id, "login": login},
                "body": body,
                "created_at": created_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            self.issue_comments.append(item)
            return item

    def add_gist(
        self,
        gist_id: str,
        *,
        github_id: int,
        login: str,
        content: str,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            gist = {
                "id": gist_id,
                "owner": {"id": github_id, "login": login},
                "created_at": created_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "files": {"openrsi-verify.txt": {"content": content}},
            }
            self.gists[gist_id] = gist
            return gist


def _make_mock_gh_handler(state: MockGitHubState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_params(self) -> dict[str, str]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            ctype = self.headers.get("Content-Type", "")
            if "application/json" in ctype:
                try:
                    data = json.loads(raw)
                    return {str(k): str(v) for k, v in data.items()}
                except Exception:
                    return {}
            parsed = urllib.parse.parse_qs(raw, keep_blank_values=True)
            return {k: v[0] for k, v in parsed.items()}

        def do_GET(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            if path == "/user":
                auth = self.headers.get("Authorization", "")
                tok = auth.replace("Bearer ", "").replace("token ", "").strip()
                with state.lock:
                    user = state.tokens.get(tok)
                if not user:
                    self._send_json(401, {"message": "Bad credentials"})
                    return
                self._send_json(200, user)
                return
            if "/issues/" in path and path.endswith("/comments"):
                parts = [p for p in path.split("/") if p]
                try:
                    num = int(parts[-2])
                except Exception:
                    num = 1
                with state.lock:
                    comments = [c for c in state.issue_comments if c.get("issue_number") == num]
                self._send_json(200, comments)
                return
            if path.startswith("/gists/"):
                gist_id = path.rstrip("/").split("/")[-1]
                with state.lock:
                    gist = state.gists.get(gist_id)
                if not gist:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(200, gist)
                return
            self._send_json(404, {"message": f"Unhandled GET {path}"})

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            params = self._read_params()
            if path == "/login/device/code":
                dc = f"dev_{uuid.uuid4().hex[:10]}"
                uc = f"OPEN-{uuid.uuid4().hex[:4].upper()}"
                with state.lock:
                    state.device_codes[dc] = {"authorized": False, "token": ""}
                self._send_json(
                    200,
                    {
                        "device_code": dc,
                        "user_code": uc,
                        "verification_uri": f"http://127.0.0.1:{self.server.server_address[1]}/login/device",
                        "expires_in": 900,
                        "interval": 1,
                    },
                )
                return
            if path == "/login/oauth/access_token":
                if "device_code" in params:
                    dc = params["device_code"]
                    with state.lock:
                        entry = state.device_codes.get(dc)
                    if not entry:
                        self._send_json(400, {"error": "expired_token"})
                        return
                    if not entry["authorized"]:
                        self._send_json(200, {"error": "authorization_pending", "interval": 1})
                        return
                    self._send_json(200, {"access_token": entry["token"], "token_type": "bearer"})
                    return
                code = params.get("code", "")
                with state.lock:
                    entry = state.oauth_codes.get(code)
                if not entry:
                    self._send_json(400, {"error": "bad_verification_code"})
                    return
                expected_challenge = entry.get("code_challenge")
                if expected_challenge:
                    verifier = params.get("code_verifier", "")
                    digest = hashlib.sha256(verifier.encode("ascii")).digest()
                    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
                    if computed != expected_challenge:
                        self._send_json(400, {"error": "invalid_pkce_verifier"})
                        return
                self._send_json(200, {"access_token": entry["token"], "token_type": "bearer"})
                return
            self._send_json(404, {"message": f"Unhandled POST {path}"})

    return Handler


@pytest.fixture
def mock_github_server():
    state = MockGitHubState()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_gh_handler(state))
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        yield {"base_url": base, "state": state}
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def app_factory(tmp_path: Path, mock_github_server):
    created_dbs: list[Path] = []

    @contextmanager
    def _build(
        *,
        db_path: Path | None = None,
        db_subdir: str | None = None,
        cleanup_on_exit: bool = True,
        **overrides: Any,
    ):
        if db_path is None:
            sub = db_subdir or f"db_{uuid.uuid4().hex[:8]}"
            db_path = tmp_path / sub / "openrsi.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        if db_path not in created_dbs:
            created_dbs.append(db_path)

        kwargs: dict[str, Any] = {
            "db_path": db_path,
            "jwt_secret": "unit-test-jwt-secret-key-32bytes!",
            "hmac_secret": "unit-test-hmac-secret-key-32bytes",
            "sandbox_tier": "subprocess_watchdog",
            "rate_limit_scale": 100.0,
            "github_client_id": "test_client_id",
            "github_client_secret": "test_client_secret",
            "github_web_base": mock_github_server["base_url"],
            "github_api_base": mock_github_server["base_url"],
            "challenge_issue_owner": "20171806011",
            "challenge_issue_repo": "openrsi",
            "challenge_issue_number": 1,
        }
        kwargs.update(overrides)
        settings = Settings(**kwargs)
        app = create_app(settings)
        try:
            with TestClient(app, base_url="http://testserver") as client:
                yield client, db_path, app
        finally:
            if cleanup_on_exit:
                cleanup_sqlite_wal_files(db_path)

    yield _build
    for p in created_dbs:
        if p.exists():
            cleanup_sqlite_wal_files(p)


@pytest.fixture
def auth_actor(mock_github_server):
    def _login(client: TestClient, *, github_id: int = 10001, login: str = "alice_test") -> dict[str, Any]:
        tok = f"ghp_test_{github_id}_{uuid.uuid4().hex[:6]}"
        mock_github_server["state"].register_token(tok, github_id, login)
        resp = client.post("/api/v1/auth/github/token-exchange", json={"github_token": tok})
        assert resp.status_code == 200, resp.text
        data = resp.json()
        return {
            "github_id": github_id,
            "login": login,
            "gh_token": tok,
            "jwt": data["access_token"],
            "csrf": data["csrf_token"],
            "bearer_headers": {"Authorization": f"Bearer {data['access_token']}"},
            "csrf_headers": {"X-OpenRSI-CSRF": data["csrf_token"]},
        }

    return _login
