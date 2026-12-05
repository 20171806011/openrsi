"""Shared E2E fixtures, deferred milestone gates, and Windows-safe test harnesses."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import gc
import hashlib
import importlib
import importlib.util
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Coroutine, Iterator, TypeVar

import jsonschema
import pytest

E2E_DIR = Path(__file__).resolve().parent
REPO_ROOT = E2E_DIR.parent.parent
VERIFIER_DIR = REPO_ROOT / "verifier"
BACKEND_DIR = REPO_ROOT / "backend"
FRONTEND_DIR = REPO_ROOT / "frontend"
BYOA_DIR = REPO_ROOT / "byoa"
SCHEMAS_DIR = REPO_ROOT / "schemas"
DATA_DIR = REPO_ROOT / "data"
REGISTRY_DIR = REPO_ROOT / "registry"
SCRIPTS_DIR = REPO_ROOT / "scripts"
GITHUB_DIR = REPO_ROOT / ".github"

if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))


# ---------------------------------------------------------------------------
# 1. Pytest CLI Options & Marker Registration
# ---------------------------------------------------------------------------


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--e2e-require-all",
        action="store_true",
        default=os.environ.get("OPENRSI_E2E_REQUIRE_ALL", "").lower() in {"1", "true", "yes"},
        help="Fail immediately instead of skipping when M1-M5 packages/files are missing.",
    )


def pytest_configure(config: pytest.Config) -> None:
    markers = [
        "tier1: Tier 1 feature coverage and interface contract tests",
        "tier2: Tier 2 boundary, corner, negative, and security rejection tests",
        "tier3: Tier 3 cross-feature pairwise integration tests",
        "tier4: Tier 4 full end-to-end real-world application scenario tests",
        "tier5: Tier 5 white-box adversarial security, concurrency, and parity tests",
        "r1: R1 permanent public GitHub core and ledger parity",
        "r2: R2 hardened two-stage GitHub Actions workflows and Lean 4 checker",
        "r3: R3 standalone multi-track verification kernel and Day-1 tasks",
        "r4: R4 portable FastAPI + SQLite WAL live server, auth, leases, SSE, HTTP /mcp",
        "r5: R5 dual-mode Web SPA and BYOA CLI/MCP integration suite",
        "lean4: Requires Lean 4 v4.36.0 toolchain",
        "playwright: Requires Playwright browser automation (Edge/Chrome/Chromium)",
        "docker_only: Requires live local Docker daemon (verified on ubuntu-latest CI)",
        "slow: Long-running integration or scenario test",
    ]
    for marker in markers:
        config.addinivalue_line("markers", marker)


# ---------------------------------------------------------------------------
# 2. Deferred Milestone Gates & Environment Probes
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def require_all(request: pytest.FixtureRequest) -> bool:
    return bool(request.config.getoption("--e2e-require-all"))


def require_path(rel_path: str | Path, milestone: str, require_all_flag: bool) -> Path:
    p = REPO_ROOT / rel_path
    if not p.exists():
        msg = f"[{milestone} pending] Required path missing: {p}"
        if require_all_flag:
            pytest.fail(msg)
        pytest.skip(msg)
    return p


def require_package(module_name: str, pkg_dir: Path, milestone: str, require_all_flag: bool):
    if not pkg_dir.exists():
        msg = f"[{milestone} pending] Package directory missing: {pkg_dir}"
        if require_all_flag:
            pytest.fail(msg)
        pytest.skip(msg)
    if str(pkg_dir) not in sys.path:
        sys.path.insert(0, str(pkg_dir))
    try:
        return importlib.import_module(module_name)
    except Exception as exc:
        msg = f"[{milestone} import failure] Cannot import {module_name}: {exc}"
        if require_all_flag:
            pytest.fail(msg)
        pytest.skip(msg)


def find_bash_executable() -> str | None:
    found = shutil.which("bash")
    if found and "system32" not in found.lower():
        return found
    for candidate in (
        Path(r"C:\Program Files\Git\bin\bash.exe"),
        Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
    ):
        if candidate.exists():
            return str(candidate)
    if found:
        return found
    return None


def docker_daemon_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        proc = subprocess.run(["docker", "info"], capture_output=True, timeout=5)
        return proc.returncode == 0
    except Exception:
        return False


def lean_executable() -> str | None:
    return shutil.which("lean")


def playwright_launch_kwargs() -> dict[str, Any]:
    local_app = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if local_app.exists() and any(local_app.glob("chromium-*/chrome-win*/chrome.exe")):
        return {"headless": True}
    if Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe").exists():
        return {"headless": True, "channel": "msedge"}
    if Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe").exists():
        return {"headless": True, "channel": "chrome"}
    return {"headless": True}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _cleanup_sqlite_files(db_path: Path) -> None:
    gc.collect()
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        for _ in range(8):
            if not p.exists():
                break
            try:
                p.unlink()
                break
            except PermissionError:
                gc.collect()
                time.sleep(0.05)


# ---------------------------------------------------------------------------
# 3. Deterministic Windows UTF-8 Environment & Milestone Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def deterministic_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "VECLIB_MAXIMUM_THREADS": "1",
            "NUMEXPR_NUM_THREADS": "1",
        }
    )
    extra = [str(p) for p in (VERIFIER_DIR, BACKEND_DIR, BYOA_DIR) if p.exists()]
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join(extra + ([existing] if existing else []))
    return env


@pytest.fixture(scope="session")
def payloads():
    import _payloads

    return _payloads


@pytest.fixture
def require_schemas(require_all: bool) -> Path:
    return require_path("schemas/verdict.v1.schema.json", "M1", require_all).parent


@pytest.fixture
def require_verifier(require_all: bool):
    mod = require_package("openrsi_verifier", VERIFIER_DIR, "M1", require_all)
    require_package("openrsi_verifier.models", VERIFIER_DIR, "M1", require_all)
    require_package("openrsi_verifier.engine", VERIFIER_DIR, "M1", require_all)
    require_package("openrsi_verifier.cli", VERIFIER_DIR, "M1", require_all)
    return mod


@pytest.fixture
def require_public_core(require_all: bool) -> Path:
    require_path("data/tasks.json", "M2", require_all)
    require_path("config.json", "M2", require_all)
    require_path(".github/workflows/openrsi-verify-submission.yml", "M2", require_all)
    return REPO_ROOT


@pytest.fixture
def require_backend(require_all: bool):
    if os.environ.get("OPENRSI_E2E_LIVE_URL"):
        return None
    require_path("backend/openrsi_backend/main.py", "M3", require_all)
    if str(VERIFIER_DIR) not in sys.path and VERIFIER_DIR.exists():
        sys.path.insert(0, str(VERIFIER_DIR))
    return require_package("openrsi_backend.main", BACKEND_DIR, "M3", require_all)


@pytest.fixture
def require_frontend(require_all: bool) -> Path:
    require_path("frontend/package.json", "M4", require_all)
    return FRONTEND_DIR


@pytest.fixture
def require_frontend_dist(require_all: bool) -> Path:
    dist_index = FRONTEND_DIR / "dist" / "index.html"
    if not dist_index.exists():
        require_path("frontend/package.json", "M4", require_all)
        msg = f"[M4 pending] Built SPA missing: {dist_index} (run npm run build in frontend/)"
        if require_all:
            pytest.fail(msg)
        pytest.skip(msg)
    return FRONTEND_DIR / "dist"


@pytest.fixture
def require_byoa(require_all: bool):
    require_path("byoa/openrsi_byoa/cli.py", "M5", require_all)
    for d in (VERIFIER_DIR, BACKEND_DIR, BYOA_DIR):
        if d.exists() and str(d) not in sys.path:
            sys.path.insert(0, str(d))
    return require_package("openrsi_byoa", BYOA_DIR, "M5", require_all)


@pytest.fixture
def require_lean4(require_all: bool) -> str:
    exe = lean_executable()
    if not exe:
        msg = "[Env] lean executable not found on PATH"
        if require_all:
            pytest.fail(msg)
        pytest.skip(msg)
    return exe


@pytest.fixture
def require_git_bash(require_all: bool) -> str:
    exe = find_bash_executable()
    if not exe:
        msg = "[Env] bash / Git Bash executable not found"
        if require_all:
            pytest.fail(msg)
        pytest.skip(msg)
    return exe


@pytest.fixture
def require_docker() -> str:
    if not docker_daemon_available():
        pytest.skip("[Env] Docker daemon unavailable locally (runs on ubuntu-latest CI)")
    return "docker"


# ---------------------------------------------------------------------------
# 4. SQLite WAL Cleanup & Verifier Helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def win_sqlite_db(tmp_path: Path) -> Iterator[tuple[Path, list[sqlite3.Connection]]]:
    conns: list[sqlite3.Connection] = []
    db_path = tmp_path / "openrsi_test.db"
    yield db_path, conns
    for conn in conns:
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
    _cleanup_sqlite_files(db_path)


@pytest.fixture
def make_envelope():
    def _build(
        task_id: str,
        code: str,
        *,
        track: str = "track_b_python",
        contributor_id: int = 216461223,
        contributor_login: str = "20171806011",
        source_channel: str = "local_cli",
        submission_id: str | None = None,
        issue_number: int | None = None,
        parent_artifact_addr: str | None = None,
    ) -> dict[str, Any]:
        code_bytes = code.encode("utf-8")
        return {
            "schema_version": "openrsi.submission.v1",
            "submission_id": submission_id or f"sub-e2e-{uuid.uuid4().hex[:12]}",
            "task_id": task_id,
            "track": track,
            "contributor_id": contributor_id,
            "contributor_login": contributor_login,
            "source_channel": source_channel,
            "issue_number": issue_number,
            "parent_artifact_addr": parent_artifact_addr,
            "code": code,
            "code_sha256": hashlib.sha256(code_bytes).hexdigest(),
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    return _build


@pytest.fixture
def run_verifier_cli(require_verifier, tmp_path: Path, deterministic_env: dict[str, str]):
    def _run(
        envelope: dict[str, Any] | str,
        *,
        sandbox: str = "subprocess_watchdog",
        work_dir: Path | None = None,
        timeout: int = 120,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, Any] | None]:
        target_dir = work_dir or tmp_path
        target_dir.mkdir(parents=True, exist_ok=True)
        env_path = target_dir / f"envelope_{uuid.uuid4().hex[:6]}.json"
        out_path = target_dir / f"verdict_{uuid.uuid4().hex[:6]}.json"
        if isinstance(envelope, str):
            env_path.write_text(envelope, encoding="utf-8")
        else:
            env_path.write_text(json.dumps(envelope, ensure_ascii=False), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "openrsi_verifier.cli",
                "verify",
                "--envelope",
                str(env_path),
                "--out",
                str(out_path),
                "--sandbox",
                sandbox,
            ],
            cwd=str(REPO_ROOT),
            env=deterministic_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        verdict = None
        if out_path.exists():
            try:
                verdict = json.loads(out_path.read_text(encoding="utf-8"))
            except Exception:
                verdict = None
        return proc, verdict

    return _run


@pytest.fixture
def validate_json_schema(require_schemas: Path):
    def _validate(instance: Any, schema_filename: str) -> None:
        schema_path = require_schemas / schema_filename
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        # Support referencing sibling schema files in schemas/ via Registry if available
        try:
            from referencing import Registry, Resource

            resources = {}
            for p in require_schemas.glob("*.json"):
                doc = json.loads(p.read_text(encoding="utf-8"))
                res = Resource.from_contents(doc)
                if "$id" in doc:
                    resources[doc["$id"]] = res
                resources[p.name] = res
                resources[p.as_uri()] = res
            registry = Registry().with_resources(resources.items())
            validator = jsonschema.Draft202012Validator(schema, registry=registry)
            validator.validate(instance)
        except ImportError:
            jsonschema.validate(instance=instance, schema=schema)

    return _validate


# ---------------------------------------------------------------------------
# 5. Ephemeral Mock GitHub Server (A1 PKCE, A2 Device, A3 Token, A4 Challenge)
# ---------------------------------------------------------------------------


class _MockGitHubState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.tokens: dict[str, dict[str, Any]] = {
            "ghp_default_user_10001": {"id": 10001, "login": "alice_e2e", "avatar_url": "https://avatars.githubusercontent.com/u/10001"},
            "ghp_default_user_10002": {"id": 10002, "login": "bob_e2e", "avatar_url": "https://avatars.githubusercontent.com/u/10002"},
        }
        self.oauth_codes: dict[str, dict[str, Any]] = {}
        self.device_codes: dict[str, dict[str, Any]] = {}
        self.issue_comments: list[dict[str, Any]] = []
        self.gists: dict[str, dict[str, Any]] = {}
        self.last_token_exchange_request: dict[str, Any] | None = None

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


def _make_mock_gh_handler(state: _MockGitHubState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_body_params(self) -> dict[str, str]:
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

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path in ("/user", "/api/user"):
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
                num = None
                try:
                    num = int(parts[-2])
                except Exception:
                    num = None
                with state.lock:
                    comments = [
                        c for c in state.issue_comments if num is None or c.get("issue_number") == num or num == 1
                    ]
                self._send_json(200, comments)
                return
            if path.startswith("/gists/") or path.startswith("/api/gists/"):
                gist_id = path.rstrip("/").split("/")[-1]
                with state.lock:
                    gist = state.gists.get(gist_id)
                if not gist:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(200, gist)
                return
            if path == "/login/oauth/authorize":
                self._send_json(200, {"ok": True})
                return
            self._send_json(404, {"message": f"Unhandled GET {path}"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            params = self._read_body_params()
            if path == "/login/device/code":
                dc = f"dev_{uuid.uuid4().hex[:12]}"
                uc = f"OPEN-{uuid.uuid4().hex[:4].upper()}"
                with state.lock:
                    state.device_codes[dc] = {"authorized": False, "token": "ghp_default_user_10001"}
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
                with state.lock:
                    state.last_token_exchange_request = dict(params)
                grant = params.get("grant_type", "")
                if "device_code" in grant or "device_code" in params:
                    dc = params.get("device_code", "")
                    with state.lock:
                        entry = state.device_codes.get(dc)
                    if not entry:
                        self._send_json(400, {"error": "expired_token"})
                        return
                    if not entry["authorized"]:
                        self._send_json(200, {"error": "authorization_pending"})
                        return
                    self._send_json(200, {"access_token": entry["token"], "token_type": "bearer", "scope": "read:user"})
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
                self._send_json(200, {"access_token": entry["token"], "token_type": "bearer", "scope": "read:user"})
                return
            self._send_json(404, {"message": f"Unhandled POST {path}"})

    return Handler


@pytest.fixture
def mock_github_server():
    state = _MockGitHubState()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_gh_handler(state))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        yield {"web_base": base, "api_base": base, "state": state}
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 6. Backend Env Factory, Live Uvicorn Server & Auth Actor Factory (R4/T3/T4)
# ---------------------------------------------------------------------------


@pytest.fixture
def backend_env_factory(require_backend, tmp_path: Path, mock_github_server, monkeypatch):
    created_dbs: list[Path] = []

    @contextmanager
    def _create(
        overrides: dict[str, str] | None = None,
        *,
        db_subdir: str | None = None,
        use_mock_github: bool = True,
        cleanup_on_exit: bool = True,
    ):
        from fastapi.testclient import TestClient

        default_db_dir = tmp_path / (db_subdir or f"db_{uuid.uuid4().hex[:8]}")
        default_db_path = default_db_dir / "openrsi.db"

        env_vars = {
            "OPENRSI_DB_PATH": str(default_db_path),
            "OPENRSI_JWT_SECRET": "e2e-test-jwt-secret-key-32bytes!",
            "OPENRSI_HMAC_SECRET": "e2e-test-hmac-secret-key-32bytes",
            "OPENRSI_SANDBOX_TIER": "subprocess_watchdog",
            "OPENRSI_CORS_ORIGINS": "https://20171806011.github.io,http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173",
            "OPENRSI_RATE_LIMIT_SCALE": "100",
            "OPENRSI_GITHUB_CLIENT_ID": "test_client_id",
            "OPENRSI_GITHUB_CLIENT_SECRET": "test_client_secret",
            "OPENRSI_CHALLENGE_ISSUE_OWNER": "20171806011",
            "OPENRSI_CHALLENGE_ISSUE_REPO": "openrsi",
            "OPENRSI_CHALLENGE_ISSUE_NUMBER": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "PYTHONHASHSEED": "0",
        }
        if use_mock_github:
            env_vars["OPENRSI_GITHUB_WEB_BASE"] = mock_github_server["web_base"]
            env_vars["OPENRSI_GITHUB_API_BASE"] = mock_github_server["api_base"]
        if overrides:
            env_vars.update(overrides)

        actual_db_path = Path(env_vars["OPENRSI_DB_PATH"])
        actual_db_path.parent.mkdir(parents=True, exist_ok=True)
        if actual_db_path not in created_dbs:
            created_dbs.append(actual_db_path)

        old_env = {k: os.environ.get(k) for k in env_vars}
        for k, v in env_vars.items():
            if v == "":
                os.environ[k] = ""
            else:
                os.environ[k] = v

        try:
            # Purge cached openrsi_backend modules so each context picks up fresh env settings
            for mod_name in [k for k in list(sys.modules) if k == "openrsi_backend" or k.startswith("openrsi_backend.")]:
                sys.modules.pop(mod_name, None)
            if str(VERIFIER_DIR) not in sys.path and VERIFIER_DIR.exists():
                sys.path.insert(0, str(VERIFIER_DIR))
            if str(BACKEND_DIR) not in sys.path:
                sys.path.insert(0, str(BACKEND_DIR))
            mod = importlib.import_module("openrsi_backend.main")
            create_fn = getattr(mod, "create_app", None)
            app = create_fn() if callable(create_fn) else mod.app
            with TestClient(app, base_url="http://testserver") as client:
                yield client, actual_db_path, app
        finally:
            for mod_name in [k for k in list(sys.modules) if k == "openrsi_backend" or k.startswith("openrsi_backend.")]:
                sys.modules.pop(mod_name, None)
            for k, prev in old_env.items():
                if prev is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = prev
            if cleanup_on_exit:
                _cleanup_sqlite_files(actual_db_path)

    yield _create
    for p in created_dbs:
        _cleanup_sqlite_files(p)


@pytest.fixture
def auth_actor_factory(mock_github_server):
    def _auth(
        client,
        *,
        github_id: int = 10001,
        login: str = "alice_e2e",
    ) -> dict[str, Any]:
        tok = f"ghp_actor_{github_id}_{uuid.uuid4().hex[:6]}"
        mock_github_server["state"].register_token(tok, github_id, login)
        resp = client.post("/api/v1/auth/github/token-exchange", json={"github_token": tok})
        assert resp.status_code == 200, f"A3 token-exchange failed: {resp.status_code} {resp.text}"
        data = resp.json()
        jwt_token = data.get("access_token") or data.get("jwt") or data.get("token")
        csrf_token = data.get("csrf_token") or client.cookies.get("openrsi_csrf", "")
        return {
            "github_id": github_id,
            "login": login,
            "gh_token": tok,
            "jwt": jwt_token,
            "csrf": csrf_token,
            "cookies": dict(resp.cookies),
            "bearer_headers": {"Authorization": f"Bearer {jwt_token}"},
            "csrf_headers": {"X-OpenRSI-CSRF": csrf_token} if csrf_token else {},
            "payload": data,
        }

    return _auth


@pytest.fixture
def spa_port() -> int:
    return _free_tcp_port()


@pytest.fixture
def live_server(require_backend, tmp_path: Path, mock_github_server, deterministic_env: dict[str, str], spa_port: int):
    external = os.environ.get("OPENRSI_E2E_LIVE_URL")
    if external:
        yield {"base_url": external.rstrip("/"), "db_path": None, "mock_gh": mock_github_server}
        return

    port = _free_tcp_port()
    db_path = tmp_path / "live_server.db"
    env = deterministic_env.copy()
    env.update(
        {
            "OPENRSI_DB_PATH": str(db_path),
            "OPENRSI_JWT_SECRET": "e2e-live-jwt-secret-key-32bytes!",
            "OPENRSI_HMAC_SECRET": "e2e-live-hmac-secret-key-32bytes",
            "OPENRSI_SANDBOX_TIER": "subprocess_watchdog",
            "OPENRSI_CORS_ORIGINS": (
                "https://20171806011.github.io,"
                "http://localhost:5173,http://127.0.0.1:5173,"
                "http://localhost:4173,http://127.0.0.1:4173,"
                f"http://127.0.0.1:{spa_port}"
            ),
            "OPENRSI_RATE_LIMIT_SCALE": "100",
            "OPENRSI_GITHUB_WEB_BASE": mock_github_server["web_base"],
            "OPENRSI_GITHUB_API_BASE": mock_github_server["api_base"],
            "OPENRSI_GITHUB_CLIENT_ID": "test_client_id",
            "OPENRSI_GITHUB_CLIENT_SECRET": "test_client_secret",
        }
    )
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "openrsi_backend.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    import httpx

    deadline = time.monotonic() + 45.0
    ready = False
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            r = httpx.get(f"{base_url}/api/v1/health", timeout=1.0)
            if r.status_code == 200:
                ready = True
                break
        except Exception:
            time.sleep(0.15)
    if not ready:
        proc.terminate()
        out, err = proc.communicate(timeout=5)
        pytest.fail(f"live_server failed to start: stdout={out!r} stderr={err!r}")
    try:
        yield {"base_url": base_url, "db_path": db_path, "mock_gh": mock_github_server}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        _cleanup_sqlite_files(db_path)


# ---------------------------------------------------------------------------
# 7. Static Pages Staging Server & Playwright Browser Fixtures (R5)
# ---------------------------------------------------------------------------


@pytest.fixture
def spa_static_server(require_frontend_dist: Path, spa_port: int):
    """Serve /openrsi/ assembling frontend/dist + data/*.json + config.json + join.txt."""
    bound_live_port = False

    @contextmanager
    def _serve(
        *,
        config_override: dict[str, Any] | None = None,
        data_overrides: dict[str, Any] | None = None,
    ) -> Iterator[str]:
        nonlocal bound_live_port
        dist_dir = require_frontend_dist
        cfg_default = {
            "schema_version": "openrsi.config.v1",
            "repo_owner": "20171806011",
            "repo_name": "openrsi",
            "pages_url": "https://20171806011.github.io/openrsi/",
            "live_api_url": "",
            "health_timeout_ms": 2500,
            "default_mode": "github_native",
            "cors_enabled": True,
        }
        if (REPO_ROOT / "config.json").exists():
            cfg_default = json.loads((REPO_ROOT / "config.json").read_text(encoding="utf-8"))
        elif (FRONTEND_DIR / "public" / "config.json").exists():
            cfg_default = json.loads((FRONTEND_DIR / "public" / "config.json").read_text(encoding="utf-8"))
        if config_override is not None:
            cfg_default.update(config_override)

        overrides = data_overrides or {}
        mime_map = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".svg": "image/svg+xml",
            ".txt": "text/plain; charset=utf-8",
            ".png": "image/png",
        }

        class StaticHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                req_path = parsed.path
                if req_path == "/openrsi":
                    self.send_response(302)
                    self.send_header("Location", "/openrsi/")
                    self.end_headers()
                    return
                if not req_path.startswith("/openrsi/"):
                    self.send_response(404)
                    self.end_headers()
                    return
                rel = req_path[len("/openrsi/") :] or "index.html"
                if rel == "config.json":
                    body = json.dumps(cfg_default).encode("utf-8")
                    self._send_bytes(200, body, "application/json; charset=utf-8")
                    return
                if rel.startswith("data/") and rel[5:] in overrides:
                    body = json.dumps(overrides[rel[5:]]).encode("utf-8")
                    self._send_bytes(200, body, "application/json; charset=utf-8")
                    return
                if rel == "join.txt":
                    for p in (REPO_ROOT / "join.txt", FRONTEND_DIR / "public" / "join.txt", BYOA_DIR / "join.txt"):
                        if p.exists():
                            self._send_bytes(200, p.read_bytes(), "text/plain; charset=utf-8")
                            return
                for root in (dist_dir, REPO_ROOT):
                    candidate = (root / rel).resolve()
                    try:
                        candidate.relative_to(root.resolve())
                    except ValueError:
                        continue
                    if candidate.is_file():
                        ctype = mime_map.get(candidate.suffix.lower(), "application/octet-stream")
                        self._send_bytes(200, candidate.read_bytes(), ctype)
                        return
                self.send_response(404)
                self.end_headers()

            def _send_bytes(self, code: int, body: bytes, ctype: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        bind_port = spa_port if (cfg_default.get("live_api_url") and not bound_live_port) else 0
        if bind_port == spa_port:
            bound_live_port = True
        srv = ThreadingHTTPServer(("127.0.0.1", bind_port), StaticHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            yield f"http://127.0.0.1:{port}/openrsi/"
        finally:
            srv.shutdown()
            srv.server_close()

    return _serve


@pytest.fixture(scope="session")
def _pw_browser_session(request: pytest.FixtureRequest):
    require_all_flag = bool(request.config.getoption("--e2e-require-all"))
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        if require_all_flag:
            pytest.fail(f"Playwright import failed: {exc}")
        pytest.skip(f"Playwright unavailable: {exc}")

    pw = sync_playwright().start()
    browser = None
    last_err = None
    attempts = [playwright_launch_kwargs()]
    for ch in ("msedge", "chrome", None):
        kw = {"headless": True} if ch is None else {"headless": True, "channel": ch}
        if kw not in attempts:
            attempts.append(kw)
    for kw in attempts:
        try:
            browser = pw.chromium.launch(**kw)
            break
        except Exception as exc:
            last_err = exc
    if browser is None:
        pw.stop()
        msg = f"No Playwright browser available on host: {last_err}"
        if require_all_flag:
            pytest.fail(msg)
        pytest.skip(msg)
    try:
        yield browser
    finally:
        try:
            browser.close()
        finally:
            pw.stop()


@pytest.fixture
def playwright_browser(_pw_browser_session):
    """Per-test isolated browser context + page + captured pageerrors/console_errors/dialogs."""
    context = _pw_browser_session.new_context(accept_downloads=True)
    page = context.new_page()
    pageerrors: list[str] = []
    console_errors: list[str] = []
    dialogs: list[str] = []

    page.on("pageerror", lambda err: pageerrors.append(str(err)))
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)

    def _on_dialog(dlg) -> None:
        dialogs.append(dlg.message)
        try:
            dlg.dismiss()
        except Exception:
            pass

    page.on("dialog", _on_dialog)
    try:
        yield {
            "browser": _pw_browser_session,
            "context": context,
            "page": page,
            "pageerrors": pageerrors,
            "console_errors": console_errors,
            "dialogs": dialogs,
        }
    finally:
        try:
            page.unroute_all(behavior="ignoreErrors")
        except Exception:
            pass
        context.close()


# ---------------------------------------------------------------------------
# 8. Stdio MCP Client Helper & Playwright-Safe Async Runner (BYOA)
# ---------------------------------------------------------------------------

_T = TypeVar("_T")


def run_async(coro: Coroutine[Any, Any, _T]) -> _T:
    """Execute a coroutine safely even when Playwright's sync event loop is active."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=1, thread_name_prefix="openrsi-e2e-async"
    ) as pool:
        return pool.submit(asyncio.run, coro).result()


@asynccontextmanager
async def open_stdio_mcp_session(env: dict[str, str]):
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "openrsi_byoa.mcp_server"],
        env=env,
        cwd=str(REPO_ROOT),
    )
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            yield session
