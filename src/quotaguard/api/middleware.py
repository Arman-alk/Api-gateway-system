"""Security headers, request correlation ID, and global exception handler middleware."""

import logging
import time
import uuid
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from quotaguard.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    InfrastructureUnavailableError,
    NotFoundError,
    QuotaExceededError,
    RateLimitExceededError,
)

logger = logging.getLogger(__name__)


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Injects a unique request ID and structured logging context into every request."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id
        request.state.start_time = time.monotonic()

        response: Response = await call_next(request)

        elapsed_ms = int((time.monotonic() - request.state.start_time) * 1000)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Response-Time"] = f"{elapsed_ms}ms"

        # Propagate any rate limit headers set by endpoints
        if hasattr(request.state, "rate_limit_headers"):
            for header_name, header_val in request.state.rate_limit_headers.items():
                response.headers[header_name] = header_val

        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Adds OWASP-recommended security response headers."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Cache-Control"] = "no-store"
        return response


def register_exception_handlers(app: FastAPI) -> None:
    """Register domain exception → HTTP response mappings."""

    @app.exception_handler(AuthenticationError)
    async def handle_auth_error(request: Request, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse(
            status_code=401,
            content={"title": "Unauthorized", "status": 401, "detail": exc.message},
        )

    @app.exception_handler(AuthorizationError)
    async def handle_authz_error(request: Request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(
            status_code=403,
            content={"title": "Forbidden", "status": 403, "detail": exc.message},
        )

    @app.exception_handler(NotFoundError)
    async def handle_not_found(request: Request, exc: NotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={"title": "Not Found", "status": 404, "detail": exc.message},
        )

    @app.exception_handler(ConflictError)
    async def handle_conflict(request: Request, exc: ConflictError) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"title": "Conflict", "status": 409, "detail": exc.message},
        )

    @app.exception_handler(RateLimitExceededError)
    async def handle_rate_limit(request: Request, exc: RateLimitExceededError) -> JSONResponse:
        return JSONResponse(
            status_code=429,
            headers={
                "Retry-After": str(exc.retry_after),
                "RateLimit-Limit": str(exc.limit),
                "RateLimit-Remaining": "0",
                "RateLimit-Reset": str(exc.reset),
            },
            content={
                "title": "Too Many Requests",
                "status": 429,
                "detail": exc.message,
                "retry_after": exc.retry_after,
            },
        )

    @app.exception_handler(QuotaExceededError)
    async def handle_quota(request: Request, exc: QuotaExceededError) -> JSONResponse:
        return JSONResponse(
            status_code=429,
            content={
                "title": "Quota Exhausted",
                "status": 429,
                "detail": exc.message,
                "monthly_quota": exc.monthly_quota,
                "current_usage": exc.current_usage,
            },
        )

    @app.exception_handler(InfrastructureUnavailableError)
    async def handle_infra(request: Request, exc: InfrastructureUnavailableError) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            headers={"Retry-After": "5"},
            content={"title": "Service Unavailable", "status": 503, "detail": exc.message},
        )

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        request_id = getattr(request.state, "request_id", "unknown")
        logger.error("Unhandled exception [request_id=%s]: %s", request_id, exc, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={
                "title": "Internal Server Error",
                "status": 500,
                "detail": "An unexpected error occurred. Please contact support.",
                "request_id": request_id,
            },
        )
