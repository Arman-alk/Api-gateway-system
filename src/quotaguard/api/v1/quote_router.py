"""Public API: GET /v1/quote — the protected, metered, rate-limited quote endpoint."""

import logging
import time

from fastapi import APIRouter, Depends, Request

from quotaguard.api.dependencies import (
    AppSettings,
    DBSession,
    RedisClient,
    get_current_api_principal,
)
from quotaguard.api.schemas import QuoteResponse
from quotaguard.core.config import RateLimitFailurePolicy
from quotaguard.core.exceptions import InfrastructureUnavailableError
from quotaguard.engine.metering.metering_engine import MeteringEngine
from quotaguard.engine.rate_limiter.gcra_limiter import GCRARateLimiter
from quotaguard.infrastructure.quotes_provider import QuotesProvider
from quotaguard.repositories.postgres import PostgresSubscriptionRepository
from quotaguard.services.auth_service import ApiPrincipal

router = APIRouter(prefix="/v1", tags=["Quotes"])
logger = logging.getLogger(__name__)


@router.get(
    "/quote",
    response_model=QuoteResponse,
    summary="Get a random quote",
    description=(
        "Returns a random quote. Requires a valid API key in the X-API-Key header. "
        "Subject to per-second, per-minute, and monthly rate limits based on subscription plan."
    ),
)
async def get_quote(
    request: Request,
    db: DBSession,
    redis: RedisClient,
    settings: AppSettings,
    principal: ApiPrincipal = Depends(get_current_api_principal),
) -> QuoteResponse:
    start = time.monotonic()

    # 1. Load subscription plan limits
    sub_repo = PostgresSubscriptionRepository(db)
    subscription = await sub_repo.get_by_org(principal.organization_id)
    if subscription is None:
        raise InfrastructureUnavailableError("No active subscription found for this organization.")
    plan = subscription.plan

    fail_closed = settings.rate_limit_failure_policy == RateLimitFailurePolicy.FAIL_CLOSED
    org_id_str = str(principal.organization_id)

    # 2. Distributed GCRA rate-limit enforcement (RPS + RPM)
    limiter = GCRARateLimiter(redis=redis, fail_closed=fail_closed)
    result = await limiter.check_rate_limit(
        organization_id=org_id_str,
        rps_limit=plan.rps_limit,
        rpm_limit=plan.rpm_limit,
        burst_capacity=plan.burst_capacity,
    )

    # 3. Monthly quota enforcement
    from datetime import UTC, datetime

    period_bucket = datetime.now(UTC).strftime("%Y-%m")
    remaining_quota = await limiter.check_monthly_quota(
        organization_id=org_id_str,
        monthly_quota=plan.monthly_quota,
        period_bucket=period_bucket,
    )

    # 4. Serve the quote and attach rate limit headers
    quote_data = QuotesProvider.get_random_quote()
    response_ms = int((time.monotonic() - start) * 1000)

    # Attach IETF and standard rate limit headers to the response
    request.state.rate_limit_headers = {
        "RateLimit-Limit": str(plan.rps_limit),
        "RateLimit-Remaining": str(result.remaining),
        "RateLimit-Reset": str(result.reset_us // 1_000_000),
        "X-RateLimit-Monthly-Remaining": str(remaining_quota),
    }

    # 5. Emit usage event asynchronously (non-blocking, fail-safe)
    client_ip = request.client.host if request.client else None
    metering = MeteringEngine(redis=redis)
    try:
        await metering.emit_usage_event(
            organization_id=principal.organization_id,
            api_key_id=principal.key_uuid,
            endpoint="/v1/quote",
            method="GET",
            status_code=200,
            response_time_ms=response_ms,
            client_ip=client_ip,
        )
    except InfrastructureUnavailableError:
        logger.warning("Metering event emission failed — stream unavailable.")

    # 6. Build response with rate-limit headers
    response = QuoteResponse(**quote_data)
    return response
