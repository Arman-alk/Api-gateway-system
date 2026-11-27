"""Usage endpoint for tenant-scoped usage reporting."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends

from quotaguard.api.dependencies import DBSession, require_permission
from quotaguard.api.schemas import UsageSummaryResponse
from quotaguard.domain.enums import PermissionCode
from quotaguard.repositories.postgres import (
    PostgresSubscriptionRepository,
    PostgresUsageRepository,
)
from quotaguard.services.auth_service import AdminPrincipal

router = APIRouter(prefix="/usage", tags=["Usage"])


@router.get(
    "",
    response_model=UsageSummaryResponse,
    summary="Get usage statistics for authenticated organization",
)
async def get_my_usage(
    db: DBSession,
    period: str | None = None,
    principal: AdminPrincipal = require_permission(PermissionCode.USAGE_READ),
) -> UsageSummaryResponse:
    period_bucket = period or datetime.now(UTC).strftime("%Y-%m")
    org_id = principal.organization_id
    if org_id is None:
        from fastapi import HTTPException

        raise HTTPException(status_code=400, detail="No organization context in token.")

    usage_repo = PostgresUsageRepository(db)
    sub_repo = PostgresSubscriptionRepository(db)

    summary = await usage_repo.get_usage_summary(org_id, period_bucket)
    sub = await sub_repo.get_by_org(org_id)
    quota = sub.plan.monthly_quota if sub else 0
    used = summary.get("total_requests", 0)

    return UsageSummaryResponse(
        organization_id=str(org_id),
        period=period_bucket,
        total_requests=used,
        successful_requests=summary.get("successful_requests", 0),
        rate_limited_requests=summary.get("rate_limited_requests", 0),
        monthly_quota=quota,
        remaining_quota=max(0, quota - used),
    )
