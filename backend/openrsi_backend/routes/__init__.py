"""FastAPI route modules for OpenRSI Live Server."""

from __future__ import annotations

from openrsi_backend.routes import auth, leases, ledger, submissions, system, tasks

__all__ = ["auth", "leases", "ledger", "submissions", "system", "tasks"]
