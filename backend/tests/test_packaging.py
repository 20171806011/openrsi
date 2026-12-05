"""Structural validation tests for backend packaging and container files."""

from __future__ import annotations

import tomllib
from pathlib import Path

import yaml

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_toml_valid() -> None:
    pyproject = BACKEND_ROOT / "pyproject.toml"
    assert pyproject.is_file()
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert data["project"]["name"] == "openrsi-backend"
    assert "openrsi-verifier>=0.1.0" in data["project"]["dependencies"]
    assert data["project"]["scripts"]["openrsi-backend"] == "openrsi_backend.main:cli_main"


def test_dockerfile_and_compose_valid() -> None:
    df = (BACKEND_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "python:3.12" in df
    assert "OPENBLAS_NUM_THREADS=1" in df
    assert "uvicorn" in df
    assert "USER openrsi" in df

    compose = yaml.safe_load((BACKEND_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["openrsi-backend"]
    assert "8000:8000" in svc["ports"]
    assert "healthcheck" in svc
    assert "./data:/app/data" in svc["volumes"]

    env_ex = (BACKEND_ROOT / ".env.example").read_text(encoding="utf-8")
    for key in (
        "OPENRSI_DB_PATH",
        "OPENRSI_JWT_SECRET",
        "OPENRSI_CORS_ORIGINS",
        "OPENRSI_GITHUB_WEB_BASE",
        "OPENRSI_GITHUB_API_BASE",
        "OPENBLAS_NUM_THREADS",
    ):
        assert key in env_ex
