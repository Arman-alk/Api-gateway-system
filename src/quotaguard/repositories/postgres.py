"""SQLAlchemy 2.0 implementations of repository interfaces with tenant scoping."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from quotaguard.domain.enums import KeyStatus
from quotaguard.infrastructure.models import (
    ApiKeyModel,
    AuditLogModel,
    OrganizationModel,
    SubscriptionModel,
    SubscriptionPlanModel,
    UsageAggregateModel,
    UsageEventModel,
    UserModel,
)
from quotaguard.repositories.interfaces import (
    IApiKeyRepository,
    IAuditLogRepository,
    IOrganizationRepository,
    IPlanRepository,
    ISubscriptionRepository,
    IUsageRepository,
    IUserRepository,
)


class PostgresOrganizationRepository(IOrganizationRepository):
    """PostgreSQL implementation of Organization repository."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create(self, organization: OrganizationModel) -> OrganizationModel:
        self.session.add(organization)
        await self.session.flush()
        return organization

    async def get_by_id(self, organization_id: uuid.UUID) -> OrganizationModel | None:
        stmt = select(OrganizationModel).where(OrganizationModel.id == organization_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_slug(self, slug: str) -> OrganizationModel | None:
        stmt = select(OrganizationModel).where(OrganizationModel.slug == slug)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_all(self, limit: int = 100, offset: int = 0) -> list[OrganizationModel]:
        stmt = (
            select(OrganizationModel)
            .order_by(OrganizationModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def update_status(
        self, organization_id: uuid.UUID, status: str
    ) -> OrganizationModel | None:
        stmt = (
            update(OrganizationModel)
            .where(OrganizationModel.id == organization_id)
            .values(status=status, updated_at=datetime.now(UTC))
            .returning(OrganizationModel)
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()


class PostgresApiKeyRepository(IApiKeyRepository):
    """PostgreSQL implementation of ApiKey repository with tenant scoping."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create(self, api_key: ApiKeyModel) -> ApiKeyModel:
        self.session.add(api_key)
        await self.session.flush()
        return api_key

    async def get_by_key_id(self, key_id: str) -> ApiKeyModel | None:
        stmt = select(ApiKeyModel).where(ApiKeyModel.key_id == key_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_id_and_org(
        self, key_uuid: uuid.UUID, organization_id: uuid.UUID
    ) -> ApiKeyModel | None:
        stmt = select(ApiKeyModel).where(
            ApiKeyModel.id == key_uuid,
            ApiKeyModel.organization_id == organization_id,
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_by_org(
        self, organization_id: uuid.UUID, include_revoked: bool = False
    ) -> list[ApiKeyModel]:
        stmt = select(ApiKeyModel).where(ApiKeyModel.organization_id == organization_id)
        if not include_revoked:
            stmt = stmt.where(
                ApiKeyModel.status.in_([KeyStatus.ACTIVE.value, KeyStatus.ROTATING.value])
            )
        stmt = stmt.order_by(ApiKeyModel.created_at.desc())
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def update_status(
        self,
        key_uuid: uuid.UUID,
        status: str,
        overlap_until: datetime | None = None,
        revoked_at: datetime | None = None,
    ) -> ApiKeyModel | None:
        values: dict[str, Any] = {"status": status}
        if overlap_until is not None:
            values["overlap_until"] = overlap_until
        if revoked_at is not None:
            values["revoked_at"] = revoked_at

        stmt = (
            update(ApiKeyModel)
            .where(ApiKeyModel.id == key_uuid)
            .values(**values)
            .returning(ApiKeyModel)
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()


class PostgresUserRepository(IUserRepository):
    """PostgreSQL implementation of User repository."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create(self, user: UserModel) -> UserModel:
        self.session.add(user)
        await self.session.flush()
        return user

    async def get_by_email(self, email: str) -> UserModel | None:
        stmt = select(UserModel).where(UserModel.email == email)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_id(self, user_id: uuid.UUID) -> UserModel | None:
        stmt = select(UserModel).where(UserModel.id == user_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()


class PostgresPlanRepository(IPlanRepository):
    """PostgreSQL implementation of SubscriptionPlan repository."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_by_tier(self, tier: str) -> SubscriptionPlanModel | None:
        stmt = select(SubscriptionPlanModel).where(SubscriptionPlanModel.tier == tier)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_id(self, plan_id: uuid.UUID) -> SubscriptionPlanModel | None:
        stmt = select(SubscriptionPlanModel).where(SubscriptionPlanModel.id == plan_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_all(self) -> list[SubscriptionPlanModel]:
        stmt = select(SubscriptionPlanModel).where(
            SubscriptionPlanModel.is_active == True  # noqa: E712
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def create(self, plan: SubscriptionPlanModel) -> SubscriptionPlanModel:
        self.session.add(plan)
        await self.session.flush()
        return plan


class PostgresSubscriptionRepository(ISubscriptionRepository):
    """PostgreSQL implementation of Subscription repository."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create(self, subscription: SubscriptionModel) -> SubscriptionModel:
        self.session.add(subscription)
        await self.session.flush()
        return subscription

    async def get_by_org(self, organization_id: uuid.UUID) -> SubscriptionModel | None:
        stmt = select(SubscriptionModel).where(SubscriptionModel.organization_id == organization_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def update_plan(
        self, organization_id: uuid.UUID, plan_id: uuid.UUID
    ) -> SubscriptionModel | None:
        stmt = (
            update(SubscriptionModel)
            .where(SubscriptionModel.organization_id == organization_id)
            .values(plan_id=plan_id, updated_at=datetime.now(UTC))
            .returning(SubscriptionModel)
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()


class PostgresUsageRepository(IUsageRepository):
    """PostgreSQL implementation of Usage repository with deduplication and aggregates."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def record_event(self, event: UsageEventModel) -> None:
        self.session.add(event)
        await self.session.flush()

    async def record_events_batch(self, events: list[UsageEventModel]) -> int:
        if not events:
            return 0
        for ev in events:
            # Idempotent insert: if already recorded by event_id, ignore
            existing = await self.session.get(UsageEventModel, ev.event_id)
            if existing is None:
                self.session.add(ev)
        await self.session.flush()
        return len(events)

    async def get_aggregate(
        self, organization_id: uuid.UUID, period_bucket: str
    ) -> UsageAggregateModel | None:
        stmt = select(UsageAggregateModel).where(
            UsageAggregateModel.organization_id == organization_id,
            UsageAggregateModel.period_bucket == period_bucket,
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def increment_aggregate(
        self,
        organization_id: uuid.UUID,
        period_bucket: str,
        total: int,
        successful: int,
        rate_limited: int,
    ) -> None:
        agg = await self.get_aggregate(organization_id, period_bucket)
        if agg is None:
            agg = UsageAggregateModel(
                organization_id=organization_id,
                period_bucket=period_bucket,
                total_requests=total,
                successful_requests=successful,
                rate_limited_requests=rate_limited,
            )
            self.session.add(agg)
        else:
            agg.total_requests += total
            agg.successful_requests += successful
            agg.rate_limited_requests += rate_limited
            agg.last_updated_at = datetime.now(UTC)
        await self.session.flush()

    async def get_usage_summary(
        self, organization_id: uuid.UUID, period_bucket: str
    ) -> dict[str, Any]:
        agg = await self.get_aggregate(organization_id, period_bucket)
        if agg is None:
            return {
                "organization_id": str(organization_id),
                "period": period_bucket,
                "total_requests": 0,
                "successful_requests": 0,
                "rate_limited_requests": 0,
            }
        return {
            "organization_id": str(organization_id),
            "period": period_bucket,
            "total_requests": agg.total_requests,
            "successful_requests": agg.successful_requests,
            "rate_limited_requests": agg.rate_limited_requests,
        }


class PostgresAuditLogRepository(IAuditLogRepository):
    """PostgreSQL implementation of AuditLog repository."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def record(self, log: AuditLogModel) -> AuditLogModel:
        self.session.add(log)
        await self.session.flush()
        return log

    async def list_by_org(
        self, organization_id: uuid.UUID | None, limit: int = 100, offset: int = 0
    ) -> list[AuditLogModel]:
        stmt = select(AuditLogModel)
        if organization_id is not None:
            stmt = stmt.where(AuditLogModel.organization_id == organization_id)
        stmt = stmt.order_by(AuditLogModel.created_at.desc()).limit(limit).offset(offset)
        result = await self.session.execute(stmt)
        return list(result.scalars().all())
