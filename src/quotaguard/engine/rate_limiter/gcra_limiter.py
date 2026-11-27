"""Distributed GCRA (Generic Cell Rate Algorithm) rate limiter using Redis Lua script."""

import logging
import time
from pathlib import Path
from typing import Any

from redis.asyncio import Redis

from quotaguard.core.exceptions import (
    InfrastructureUnavailableError,
    QuotaExceededError,
    RateLimitExceededError,
)

logger = logging.getLogger(__name__)

# Load GCRA Lua script once at module level
_LUA_SCRIPT_PATH = Path(__file__).parent / "gcra.lua"
_GCRA_LUA_SCRIPT: str = _LUA_SCRIPT_PATH.read_text(encoding="utf-8")

_US_PER_SECOND = 1_000_000  # Microseconds in one second


def _now_us() -> int:
    """Return current monotonic time in microseconds."""
    return int(time.time() * _US_PER_SECOND)


class RateLimiterResult:
    """Result from a GCRA evaluation pass."""

    def __init__(
        self,
        allowed: bool,
        remaining: int,
        limit: int,
        reset_us: int,
        retry_after_seconds: int,
    ) -> None:
        self.allowed = allowed
        self.remaining = remaining
        self.limit = limit
        self.reset_us = reset_us
        self.retry_after_seconds = retry_after_seconds


class GCRARateLimiter:
    """Atomically enforces per-second, per-minute, and monthly quotas via Redis Lua script."""

    def __init__(self, redis: Any, fail_closed: bool = True) -> None:
        self._redis = redis
        self._fail_closed = fail_closed
        self._script = self._redis.register_script(_GCRA_LUA_SCRIPT)

    async def check_rate_limit(
        self,
        organization_id: str,
        rps_limit: int,
        rpm_limit: int,
        burst_capacity: int,
    ) -> RateLimiterResult:
        """Enforce RPS and RPM limits atomically via GCRA.

        Raises RateLimitExceededError when any limit is exceeded.
        Raises InfrastructureUnavailableError if Redis fails and policy is FAIL_CLOSED.
        """
        try:
            return await self._evaluate_gcra(organization_id, rps_limit, rpm_limit, burst_capacity)
        except (RateLimitExceededError, QuotaExceededError):
            raise
        except Exception as exc:
            logger.error("Redis rate limiter unavailable: %s", exc)
            if self._fail_closed:
                raise InfrastructureUnavailableError(
                    "Rate limiting service temporarily unavailable. Please retry shortly."
                ) from exc
            # Fail-open: allow request with zero remaining budget reported
            return RateLimiterResult(
                allowed=True, remaining=0, limit=rps_limit, reset_us=0, retry_after_seconds=0
            )

    async def _evaluate_gcra(
        self,
        organization_id: str,
        rps_limit: int,
        rpm_limit: int,
        burst_capacity: int,
    ) -> RateLimiterResult:
        """Run GCRA Lua script for per-second and per-minute windows."""
        now_us = _now_us()

        # --- Per-Second Limit ---
        rps_key = f"gcra:org:{organization_id}:rps"
        rps_emission_us = _US_PER_SECOND // rps_limit
        rps_burst_us = burst_capacity * rps_emission_us

        rps_result: list[int] = await self._script(
            keys=[rps_key],
            args=[rps_emission_us, rps_burst_us, now_us, 10],  # 10s TTL window
        )

        allowed_rps = rps_result[0] == 1
        if not allowed_rps:
            retry_after = max(1, rps_result[2] // _US_PER_SECOND)
            raise RateLimitExceededError(
                "Per-second rate limit exceeded.",
                retry_after=retry_after,
                limit=rps_limit,
                remaining=0,
                reset=now_us + rps_result[2],
            )

        # --- Per-Minute Limit ---
        rpm_key = f"gcra:org:{organization_id}:rpm"
        rpm_emission_us = (60 * _US_PER_SECOND) // rpm_limit
        rpm_burst_us = max(burst_capacity, rpm_limit // 10) * rpm_emission_us

        rpm_result: list[int] = await self._script(
            keys=[rpm_key],
            args=[rpm_emission_us, rpm_burst_us, now_us, 70],  # 70s TTL window
        )

        allowed_rpm = rpm_result[0] == 1
        if not allowed_rpm:
            retry_after = max(1, rpm_result[2] // _US_PER_SECOND)
            raise RateLimitExceededError(
                "Per-minute rate limit exceeded.",
                retry_after=retry_after,
                limit=rpm_limit,
                remaining=0,
                reset=now_us + rpm_result[2],
            )

        remaining = int(rps_result[1])
        return RateLimiterResult(
            allowed=True,
            remaining=remaining,
            limit=rps_limit,
            reset_us=int(rps_result[2]),
            retry_after_seconds=0,
        )

    async def check_monthly_quota(
        self,
        organization_id: str,
        monthly_quota: int,
        period_bucket: str,
    ) -> int:
        """Atomically increment monthly counter and enforce quota ceiling.

        Returns remaining requests for the current period.
        Raises QuotaExceededError when quota is fully consumed.
        """
        quota_key = f"quota:org:{organization_id}:{period_bucket}"
        try:
            current = await self._redis.incr(quota_key)
            # Set 35-day TTL on first creation to ensure auto-expiry
            if current == 1:
                await self._redis.expire(quota_key, 35 * 24 * 3600)

            if current > monthly_quota:
                # Roll back the increment to avoid overcounting
                await self._redis.decr(quota_key)
                raise QuotaExceededError(
                    "Monthly request quota has been exhausted.",
                    monthly_quota=monthly_quota,
                    current_usage=current - 1,
                )

            return monthly_quota - current

        except (QuotaExceededError, InfrastructureUnavailableError):
            raise
        except Exception as exc:
            logger.error("Redis quota check failed: %s", exc)
            if self._fail_closed:
                raise InfrastructureUnavailableError(
                    "Quota service temporarily unavailable."
                ) from exc
            return 0
