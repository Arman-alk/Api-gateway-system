"""Rate limiter unit tests using in-memory FakeRedis."""

import uuid
from typing import Any

import pytest
from conftest import FakeRedis

from quotaguard.engine.rate_limiter.gcra_limiter import GCRARateLimiter


class FakeRedisWithScript(FakeRedis):
    """Extend FakeRedis to simulate GCRA Lua script behavior via pure Python."""

    def __init__(self) -> None:
        super().__init__()
        self.incr_data: dict[str, int] = {}

    def register_script(self, script: str) -> Any:
        """Return a callable that simulates GCRA in Python for testing."""
        gcra_state: dict[str, int] = {}

        async def gcra_script(keys: list[str], args: list[Any]) -> list[int]:
            key = keys[0]
            emission_interval = int(args[0])
            burst_tolerance = int(args[1])
            now_us = int(args[2])
            _ttl = int(args[3])

            tat = gcra_state.get(key, now_us)
            tat_base = max(now_us, tat)
            new_tat = tat_base + emission_interval
            allow_at = new_tat - burst_tolerance

            if allow_at > now_us:
                retry_after = allow_at - now_us
                return [0, 0, retry_after]

            gcra_state[key] = new_tat
            remaining_us = burst_tolerance - (new_tat - now_us)
            remaining = max(0, remaining_us // emission_interval)
            return [1, remaining, new_tat]

        return gcra_script

    async def incr(self, key: str) -> int:
        self.incr_data[key] = self.incr_data.get(key, 0) + 1
        return self.incr_data[key]

    async def decr(self, key: str) -> int:
        self.incr_data[key] = max(0, self.incr_data.get(key, 0) - 1)
        return self.incr_data[key]

    async def expire(self, key: str, ttl: int) -> bool:
        return True


@pytest.mark.asyncio
class TestGCRARateLimiter:
    """Unit tests for distributed GCRA rate limiter with fake Redis backend."""

    def _make_limiter(self, fail_closed: bool = True) -> GCRARateLimiter:
        return GCRARateLimiter(redis=FakeRedisWithScript(), fail_closed=fail_closed)

    async def test_first_request_allowed(self) -> None:
        limiter = self._make_limiter()
        result = await limiter.check_rate_limit(
            organization_id="org-001",
            rps_limit=10,
            rpm_limit=100,
            burst_capacity=20,
        )
        assert result.allowed is True
        assert result.remaining >= 0

    async def test_burst_allowed_within_capacity(self) -> None:
        limiter = self._make_limiter()
        # Send 5 requests within burst capacity of 20
        for _ in range(5):
            result = await limiter.check_rate_limit(
                organization_id="org-burst",
                rps_limit=10,
                rpm_limit=600,
                burst_capacity=20,
            )
            assert result.allowed is True

    async def test_monthly_quota_enforcement(self) -> None:
        redis = FakeRedisWithScript()
        limiter = GCRARateLimiter(redis=redis, fail_closed=True)
        org_id = "org-quota"
        period = "2026-11"

        # Simulate quota exactly hit
        redis.incr_data[f"quota:org:{org_id}:{period}"] = 9
        remaining = await limiter.check_monthly_quota(
            organization_id=org_id, monthly_quota=10, period_bucket=period
        )
        assert remaining == 0

    async def test_monthly_quota_exceeded_raises(self) -> None:
        redis = FakeRedisWithScript()
        limiter = GCRARateLimiter(redis=redis, fail_closed=True)
        org_id = "org-exceeded"
        period = "2026-11"

        # Set counter at the quota limit
        redis.incr_data[f"quota:org:{org_id}:{period}"] = 10

        from quotaguard.core.exceptions import QuotaExceededError

        with pytest.raises(QuotaExceededError):
            await limiter.check_monthly_quota(
                organization_id=org_id, monthly_quota=10, period_bucket=period
            )


@pytest.mark.asyncio
class TestMeteringEngine:
    """Unit tests for Redis Streams metering event emission."""

    async def test_emit_usage_event_writes_to_stream(self) -> None:
        from quotaguard.engine.metering.metering_engine import (
            USAGE_STREAM_NAME,
            MeteringEngine,
        )

        redis = FakeRedis()
        engine = MeteringEngine(redis=redis)
        org_id = uuid.uuid4()
        key_id = uuid.uuid4()

        stream_id = await engine.emit_usage_event(
            organization_id=org_id,
            api_key_id=key_id,
            endpoint="/v1/quote",
            method="GET",
            status_code=200,
            response_time_ms=12,
            client_ip="192.168.1.1",
        )

        assert stream_id is not None
        assert USAGE_STREAM_NAME in redis.streams
        events = redis.streams[USAGE_STREAM_NAME]
        assert len(events) == 1
        emitted = events[0]["fields"]
        assert emitted["organization_id"] == str(org_id)
        assert emitted["api_key_id"] == str(key_id)
        assert emitted["endpoint"] == "/v1/quote"
        assert emitted["status_code"] == "200"
