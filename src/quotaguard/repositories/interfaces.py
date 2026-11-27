"""Abstract repository interfaces following the Repository Pattern."""

import uuid
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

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


class IOrganizationRepository(ABC):
    """Interface for Organization entity persistence."""

    @abstractmethod
    async def create(self, organization: OrganizationModel) -> OrganizationModel: ...

    @abstractmethod
    async def get_by_id(self, organization_id: uuid.UUID) -> OrganizationModel | None: ...

    @abstractmethod
    async def get_by_slug(self, slug: str) -> OrganizationModel | None: ...

    @abstractmethod
    async def list_all(self, limit: int = 100, offset: int = 0) -> list[OrganizationModel]: ...

    @abstractmethod
    async def update_status(
        self, organization_id: uuid.UUID, status: str
    ) -> OrganizationModel | None: ...


class IApiKeyRepository(ABC):
    """Interface for ApiKey entity persistence."""

    @abstractmethod
    async def create(self, api_key: ApiKeyModel) -> ApiKeyModel: ...

    @abstractmethod
    async def get_by_key_id(self, key_id: str) -> ApiKeyModel | None: ...

    @abstractmethod
    async def get_by_id_and_org(
        self, key_uuid: uuid.UUID, organization_id: uuid.UUID
    ) -> ApiKeyModel | None: ...

    @abstractmethod
    async def list_by_org(
        self, organization_id: uuid.UUID, include_revoked: bool = False
    ) -> list[ApiKeyModel]: ...

    @abstractmethod
    async def update_status(
        self,
        key_uuid: uuid.UUID,
        status: str,
        overlap_until: datetime | None = None,
        revoked_at: datetime | None = None,
    ) -> ApiKeyModel | None: ...


class IUserRepository(ABC):
    """Interface for User entity persistence."""

    @abstractmethod
    async def create(self, user: UserModel) -> UserModel: ...

    @abstractmethod
    async def get_by_email(self, email: str) -> UserModel | None: ...

    @abstractmethod
    async def get_by_id(self, user_id: uuid.UUID) -> UserModel | None: ...


class IPlanRepository(ABC):
    """Interface for SubscriptionPlan entity persistence."""

    @abstractmethod
    async def get_by_tier(self, tier: str) -> SubscriptionPlanModel | None: ...

    @abstractmethod
    async def get_by_id(self, plan_id: uuid.UUID) -> SubscriptionPlanModel | None: ...

    @abstractmethod
    async def list_all(self) -> list[SubscriptionPlanModel]: ...

    @abstractmethod
    async def create(self, plan: SubscriptionPlanModel) -> SubscriptionPlanModel: ...


class ISubscriptionRepository(ABC):
    """Interface for Subscription entity persistence."""

    @abstractmethod
    async def create(self, subscription: SubscriptionModel) -> SubscriptionModel: ...

    @abstractmethod
    async def get_by_org(self, organization_id: uuid.UUID) -> SubscriptionModel | None: ...

    @abstractmethod
    async def update_plan(
        self, organization_id: uuid.UUID, plan_id: uuid.UUID
    ) -> SubscriptionModel | None: ...


class IUsageRepository(ABC):
    """Interface for UsageEvent and UsageAggregate persistence."""

    @abstractmethod
    async def record_event(self, event: UsageEventModel) -> None: ...

    @abstractmethod
    async def record_events_batch(self, events: list[UsageEventModel]) -> int: ...

    @abstractmethod
    async def get_aggregate(
        self, organization_id: uuid.UUID, period_bucket: str
    ) -> UsageAggregateModel | None: ...

    @abstractmethod
    async def increment_aggregate(
        self,
        organization_id: uuid.UUID,
        period_bucket: str,
        total: int,
        successful: int,
        rate_limited: int,
    ) -> None: ...

    @abstractmethod
    async def get_usage_summary(
        self, organization_id: uuid.UUID, period_bucket: str
    ) -> dict[str, Any]: ...


class IAuditLogRepository(ABC):
    """Interface for AuditLog persistence."""

    @abstractmethod
    async def record(self, log: AuditLogModel) -> AuditLogModel: ...

    @abstractmethod
    async def list_by_org(
        self, organization_id: uuid.UUID | None, limit: int = 100, offset: int = 0
    ) -> list[AuditLogModel]: ...
