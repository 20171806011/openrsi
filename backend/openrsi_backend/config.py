"""Configuration settings and deterministic environment setup for OpenRSI Live Server."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

DEFAULT_CORS_ORIGINS: list[str] = [
    "https://20171806011.github.io",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]

DEFAULT_JOIN_TXT = """# OpenRSI Agent Onboarding Manifest (/join.txt)
# Version: 1.0
# Portal: https://20171806011.github.io/openrsi/
# Repo:   https://github.com/20171806011/openrsi

1. Live Server Endpoints:
   - GET  /api/v1/health
   - GET  /api/v1/snapshot
   - GET  /api/v1/tasks
   - POST /api/v1/tasks/{task_id}/claim
   - POST /api/v1/submissions
   - GET  /api/v1/submissions/{submission_id}/stream (SSE)
   - POST /mcp (Stateless Streamable HTTP MCP: 12 tools + 4 resources)

2. Day-1 Tasks (B1-B6):
   b1-kv-quant-2bit, b1-o1-assoc-recall, b1-sparse-routing,
   b1-theory-error-bound, b1-theory-error-bound-lean,
   b2-continual-update, b3-deep-reasoning-loop,
   b4-sample-efficient-opt, b5-length-extrapolation, b6-low-rank-tensor

3. UNTRUSTED_DATA Isolation:
   All contributor-authored text returned by /mcp is framed in fresh
   <<<UNTRUSTED_DATA_<16hex>>>> ... <<<END_UNTRUSTED_DATA_<16hex>>>> delimiters.
"""


def detect_repo_root() -> Path:
    """Locate the OpenRSI repository root if running inside a source checkout."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "schemas").is_dir() and (parent / "verifier").is_dir():
            return parent
    return Path.cwd()


def enforce_deterministic_env() -> None:
    """Enforce single-threaded BLAS and deterministic Python runtime defaults."""
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    os.environ.setdefault("MKL_NUM_THREADS", "1")
    os.environ.setdefault("VECLIB_MAXIMUM_THREADS", "1")
    os.environ.setdefault("NUMEXPR_NUM_THREADS", "1")
    os.environ.setdefault("PYTHONHASHSEED", "0")


class Settings(BaseSettings):
    """Runtime configuration loaded from OPENRSI_* environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="OPENRSI_",
        env_file=".env",
        extra="ignore",
    )

    # Server
    app_name: str = "OpenRSI Live Server"
    version: str = "0.1.0"
    host: str = "127.0.0.1"
    port: int = 8000
    public_base_url: str = "http://127.0.0.1:8000"
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: list(DEFAULT_CORS_ORIGINS)
    )

    # Persistence & Repo Paths
    db_path: Path = Path("backend_data/openrsi.db")
    data_dir: Path | None = None
    registry_dir: Path | None = None
    join_txt_path: Path | None = None
    seed_from_data_dir: bool = True
    seed_verify_baselines: bool = False

    # Verifier & Limits
    sandbox_tier: Literal["auto", "docker", "linux_unshare_seccomp", "subprocess_watchdog"] = "auto"
    hmac_secret: str = ""
    worker_concurrency: int = Field(default=2, ge=1, le=16)
    max_body_bytes: int = Field(default=524_288, ge=1024)
    max_code_bytes: int = Field(default=262_144, ge=1024)

    # Leases
    default_lease_ttl_hours: int = Field(default=24, ge=1)
    max_lease_renewals: int = Field(default=3, ge=0)

    # Auth & JWT (A1-A4)
    jwt_secret: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    jwt_ttl_seconds: int = Field(default=86_400, ge=60)
    session_cookie_name: str = "openrsi_session"
    cookie_secure: bool = False
    github_client_id: str = ""
    github_client_secret: str = ""
    github_web_base: str = "https://github.com"
    github_api_base: str = "https://api.github.com"
    oauth_redirect_uri: str = ""
    challenge_issue_owner: str = "20171806011"
    challenge_issue_repo: str = "openrsi"
    challenge_issue_number: int = Field(default=1, ge=1)
    challenge_ttl_seconds: int = Field(default=900, ge=1)

    # Rate Limiting
    rate_limit_scale: float = Field(default=1.0, gt=0.0)
    rate_limit_auth_per_min: int = Field(default=10, ge=1)
    rate_limit_write_per_min: int = Field(default=20, ge=1)
    rate_limit_submit_per_min: int = Field(default=5, ge=1)
    max_concurrent_submissions_per_user: int = Field(default=2, ge=1)

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_and_validate_cors_origins(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise ValueError("OPENRSI_CORS_ORIGINS cannot be empty")
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                if not isinstance(parsed, list):
                    raise ValueError("OPENRSI_CORS_ORIGINS JSON must be a list of strings")
                items = [str(item).strip() for item in parsed]
            else:
                items = [part.strip() for part in stripped.split(",")]
        elif isinstance(value, (list, tuple, set)):
            items = [str(item).strip() for item in value]
        else:
            raise ValueError("OPENRSI_CORS_ORIGINS must be a comma-separated string or list")

        cleaned = [origin.rstrip("/") for origin in items if origin]
        if not cleaned:
            raise ValueError("OPENRSI_CORS_ORIGINS must include at least one explicit origin")
        for origin in cleaned:
            if origin == "*" or "*" in origin:
                raise ValueError(
                    "Wildcard '*' is forbidden in OPENRSI_CORS_ORIGINS when credentials are enabled"
                )
        return cleaned

    def effective_rate_limit(self, base_limit: int) -> int:
        return max(1, int(round(base_limit * self.rate_limit_scale)))

    def resolve_data_dir(self) -> Path | None:
        if self.data_dir is not None:
            return self.data_dir
        candidate = detect_repo_root() / "data"
        return candidate if candidate.is_dir() else None

    def resolve_join_txt(self) -> str:
        candidates = []
        if self.join_txt_path is not None:
            candidates.append(self.join_txt_path)
        repo_root = detect_repo_root()
        candidates.append(repo_root / "join.txt")
        candidates.append(Path("/app/join.txt"))
        for path in candidates:
            if path.is_file():
                return path.read_text(encoding="utf-8")
        return DEFAULT_JOIN_TXT
