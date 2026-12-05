"""FastAPI application factory, lifespan lifecycle, middleware wiring, and CLI entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from openrsi_backend.config import Settings, enforce_deterministic_env
from openrsi_backend.db import DatabaseManager, init_and_seed_db
from openrsi_backend.mcp_http import router as mcp_router
from openrsi_backend.routes import auth, leases, ledger, submissions, system, tasks
from openrsi_backend.security import (
    SecurityAndBodyLimitMiddleware,
    SlidingWindowRateLimiter,
    sanitize_untrusted_structure,
)
from openrsi_backend.worker import VerificationWorker


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the OpenRSI Live Server FastAPI application."""
    enforce_deterministic_env()
    active_settings = settings or Settings()
    db_manager = DatabaseManager(active_settings.db_path)
    init_and_seed_db(db_manager, active_settings)
    worker = VerificationWorker(active_settings, db_manager)
    rate_limiter = SlidingWindowRateLimiter()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        await worker.start()
        try:
            yield
        finally:
            await worker.stop()
            db_manager.close_all()

    app = FastAPI(
        title=active_settings.app_name,
        version=active_settings.version,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    app.state.settings = active_settings
    app.state.db = db_manager
    app.state.worker = worker
    app.state.rate_limiter = rate_limiter

    # Middleware execution order is LIFO: SecurityAndBodyLimitMiddleware runs inside CORSMiddleware
    # so 413/429 responses still carry valid CORS headers for explicitly allowed origins.
    app.add_middleware(
        SecurityAndBodyLimitMiddleware,
        max_body_bytes=active_settings.max_body_bytes,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=active_settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-OpenRSI-CSRF"],
        expose_headers=["Retry-After"],
    )

    @app.exception_handler(HTTPException)
    async def _http_exc_handler(_req: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_exc_handler(_req: Request, exc: RequestValidationError) -> JSONResponse:
        safe_errors = sanitize_untrusted_structure(jsonable_encoder(exc.errors()), max_str_len=2000)
        return JSONResponse(
            status_code=422,
            content={"detail": "Validation error", "errors": safe_errors},
        )

    app.include_router(system.router)
    app.include_router(auth.router)
    app.include_router(tasks.router)
    app.include_router(leases.router)
    app.include_router(submissions.router)
    app.include_router(ledger.router)
    app.include_router(mcp_router)

    return app


_default_app: FastAPI | None = None


def __getattr__(name: str) -> Any:
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def cli_main() -> None:
    """CLI entrypoint (`openrsi-backend`)."""
    settings = Settings()
    enforce_deterministic_env()
    uvicorn.run(
        "openrsi_backend.main:app",
        host=settings.host,
        port=settings.port,
        reload=False,
    )


if __name__ == "__main__":
    cli_main()
