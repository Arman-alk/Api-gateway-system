"""FastAPI application entrypoint, router registration, and lifecycle management."""

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI

from quotaguard import __version__
from quotaguard.api.admin.admin_router import router as admin_router
from quotaguard.api.middleware import (
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
    register_exception_handlers,
)
from quotaguard.api.usage_router import router as usage_router
from quotaguard.api.v1.quote_router import router as quote_router
from quotaguard.core.config import get_settings
from quotaguard.core.logging import setup_logging
from quotaguard.infrastructure.database import close_database_connections
from quotaguard.infrastructure.redis import close_redis_connections, ping_redis

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application startup and graceful shutdown lifecycle."""
    settings = get_settings()
    setup_logging(level="DEBUG" if settings.debug else "INFO")
    logger.info("QuotaGuard v%s starting up [env=%s]", __version__, settings.app_env)

    redis_ok = await ping_redis()
    if not redis_ok:
        logger.warning("Redis is not reachable at startup — rate limiting will fail-closed.")

    yield

    # Cleanup
    logger.info("QuotaGuard shutting down...")
    await close_database_connections()
    await close_redis_connections()
    logger.info("Connections closed. Goodbye.")


def create_app() -> FastAPI:
    """Factory function building and configuring the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title="QuotaGuard API",
        description=(
            "Multi-tenant API Access, Distributed Rate Limiting, and Metering Platform. "
            "Built for production SaaS infrastructure."
        ),
        version=__version__,
        docs_url="/docs" if settings.debug else None,
        redoc_url="/redoc" if settings.debug else None,
        openapi_url="/openapi.json" if settings.debug else None,
        lifespan=lifespan,
    )

    # Middleware (registered in reverse order — last added runs first)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)

    # Domain exception → HTTP response handlers
    register_exception_handlers(app)

    # Routers
    app.include_router(quote_router)
    app.include_router(admin_router)
    app.include_router(usage_router)

    # Health endpoints (unauthenticated)
    @app.get("/health", tags=["Ops"], summary="Liveness probe")
    async def health() -> dict[str, Any]:
        return {
            "status": "healthy",
            "version": __version__,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.get("/ready", tags=["Ops"], summary="Readiness probe")
    async def ready() -> dict[str, Any]:
        redis_ok = await ping_redis()
        # DB connectivity check
        db_ok = True
        try:
            from quotaguard.infrastructure.database import get_engine

            async with get_engine().connect() as conn:
                await conn.execute(__import__("sqlalchemy").text("SELECT 1"))
        except Exception:
            db_ok = False

        all_ok = redis_ok and db_ok
        return {
            "status": "ready" if all_ok else "degraded",
            "database": db_ok,
            "redis": redis_ok,
        }

    return app


app = create_app()
