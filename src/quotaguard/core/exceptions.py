"""Domain and application exceptions for QuotaGuard."""

from typing import Any


class QuotaGuardException(Exception):
    """Base exception for all domain and operational errors."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class AuthenticationError(QuotaGuardException):
    """Raised when authentication credentials are missing, invalid, expired, or revoked."""


class AuthorizationError(QuotaGuardException):
    """Raised when a principal lacks permission for an action or attempts cross-tenant access."""


class NotFoundError(QuotaGuardException):
    """Raised when a requested resource does not exist."""


class ConflictError(QuotaGuardException):
    """Raised when an operation encounters a state conflict (e.g. duplicate key)."""


class RateLimitExceededError(QuotaGuardException):
    """Raised when a request exceeds per-second or per-minute rate limits."""

    def __init__(
        self,
        message: str = "Rate limit exceeded",
        retry_after: int = 1,
        limit: int = 0,
        remaining: int = 0,
        reset: int = 0,
    ) -> None:
        super().__init__(
            message,
            {
                "retry_after": retry_after,
                "limit": limit,
                "remaining": remaining,
                "reset": reset,
            },
        )
        self.retry_after = retry_after
        self.limit = limit
        self.remaining = remaining
        self.reset = reset


class QuotaExceededError(QuotaGuardException):
    """Raised when an organization has exhausted its monthly request quota."""

    def __init__(
        self,
        message: str = "Monthly request quota exhausted",
        monthly_quota: int = 0,
        current_usage: int = 0,
    ) -> None:
        super().__init__(
            message,
            {
                "monthly_quota": monthly_quota,
                "current_usage": current_usage,
            },
        )
        self.monthly_quota = monthly_quota
        self.current_usage = current_usage


class InfrastructureUnavailableError(QuotaGuardException):
    """Raised when a required infrastructure dependency (Redis, PostgreSQL) is unavailable."""
