"""Plan and subscription management service."""

import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from quotaguard.core.exceptions import ConflictError, NotFoundError
from quotaguard.domain.enums import ActorType, OrgStatus, PlanTier, SubscriptionStatus
from quotaguard.infrastructure.models import (
    AuditLogModel,
    OrganizationModel,
    SubscriptionModel,
    SubscriptionPlanModel,
)
from quotaguard.repositories.interfaces import (
    IAuditLogRepository,
    IOrganizationRepository,
    IPlanRepository,
    ISubscriptionRepository,
)

logger = logging.getLogger(__name__)

PLAN_DEFAULTS: dict[str, dict[str, Any]] = {
    PlanTier.FREE: {
        "name": "Free",
        "rps_limit": 5,
        "rpm_limit": 60,
        "monthly_quota": 10_000,
        "burst_capacity": 10,
    },
    PlanTier.STARTER: {
        "name": "Starter",
        "rps_limit": 20,
        "rpm_limit": 300,
        "monthly_quota": 100_000,
        "burst_capacity": 40,
    },
    PlanTier.PRO: {
        "name": "Pro",
        "rps_limit": 100,
        "rpm_limit": 1500,
        "monthly_quota": 1_000_000,
        "burst_capacity": 200,
    },
    PlanTier.ENTERPRISE: {
        "name": "Enterprise",
        "rps_limit": 1000,
        "rpm_limit": 15000,
        "monthly_quota": 100_000_000,
        "burst_capacity": 2000,
    },
}


class PlanService:
    """Manages subscription plans and organization lifecycle transitions."""

    def __init__(
        self,
        org_repo: IOrganizationRepository,
        plan_repo: IPlanRepository,
        sub_repo: ISubscriptionRepository,
        audit_repo: IAuditLogRepository,
    ) -> None:
        self._org_repo = org_repo
        self._plan_repo = plan_repo
        self._sub_repo = sub_repo
        self._audit_repo = audit_repo

    async def get_or_create_plan(self, tier: PlanTier) -> SubscriptionPlanModel:
        """Retrieve an existing plan tier or seed it from defaults."""
        plan = await self._plan_repo.get_by_tier(tier.value)
        if plan is None:
            defaults = PLAN_DEFAULTS[tier]
            now = datetime.now(UTC)
            plan = SubscriptionPlanModel(
                id=uuid.uuid4(),
                tier=tier.value,
                name=defaults["name"],
                rps_limit=defaults["rps_limit"],
                rpm_limit=defaults["rpm_limit"],
                monthly_quota=defaults["monthly_quota"],
                burst_capacity=defaults["burst_capacity"],
                is_active=True,
                created_at=now,
                updated_at=now,
            )
            plan = await self._plan_repo.create(plan)
        return plan

    async def create_organization(
        self,
        name: str,
        slug: str,
        actor_id: uuid.UUID,
        plan_tier: PlanTier = PlanTier.FREE,
    ) -> tuple[OrganizationModel, SubscriptionModel]:
        """Create an organization with its initial subscription."""
        existing = await self._org_repo.get_by_slug(slug)
        if existing is not None:
            raise ConflictError(f"Organization slug '{slug}' is already taken.")

        now = datetime.now(UTC)
        org = OrganizationModel(
            id=uuid.uuid4(),
            name=name,
            slug=slug,
            status=OrgStatus.ACTIVE.value,
            created_at=now,
            updated_at=now,
        )
        created_org = await self._org_repo.create(org)

        plan = await self.get_or_create_plan(plan_tier)
        sub = SubscriptionModel(
            id=uuid.uuid4(),
            organization_id=created_org.id,
            plan_id=plan.id,
            status=SubscriptionStatus.ACTIVE.value,
            current_period_start=now,
            current_period_end=now + timedelta(days=30),
            created_at=now,
            updated_at=now,
        )
        created_sub = await self._sub_repo.create(sub)

        await self._audit_repo.record(
            AuditLogModel(
                id=uuid.uuid4(),
                organization_id=created_org.id,
                actor_id=actor_id,
                actor_type=ActorType.USER.value,
                action="organization.created",
                resource_type="organization",
                resource_id=str(created_org.id),
                after_state={"name": name, "slug": slug, "plan": plan_tier.value},
                created_at=now,
            )
        )
        return created_org, created_sub

    async def change_plan(
        self,
        organization_id: uuid.UUID,
        new_tier: PlanTier,
        actor_id: uuid.UUID,
    ) -> SubscriptionModel:
        """Change an organization's plan tier (mid-cycle usage is retained, not reset)."""
        sub = await self._sub_repo.get_by_org(organization_id)
        if sub is None:
            raise NotFoundError(f"No subscription found for organization {organization_id}.")

        new_plan = await self.get_or_create_plan(new_tier)
        updated = await self._sub_repo.update_plan(organization_id, new_plan.id)
        if updated is None:
            raise NotFoundError("Failed to update subscription.")

        await self._audit_repo.record(
            AuditLogModel(
                id=uuid.uuid4(),
                organization_id=organization_id,
                actor_id=actor_id,
                actor_type=ActorType.USER.value,
                action="subscription.plan_changed",
                resource_type="subscription",
                resource_id=str(sub.id),
                before_state={"plan_id": str(sub.plan_id)},
                after_state={"new_plan_id": str(new_plan.id), "new_tier": new_tier.value},
                created_at=datetime.now(UTC),
            )
        )
        return updated

    async def suspend_organization(
        self, organization_id: uuid.UUID, actor_id: uuid.UUID
    ) -> OrganizationModel | None:
        result = await self._org_repo.update_status(organization_id, OrgStatus.SUSPENDED.value)
        if result:
            await self._audit_repo.record(
                AuditLogModel(
                    id=uuid.uuid4(),
                    organization_id=organization_id,
                    actor_id=actor_id,
                    actor_type=ActorType.USER.value,
                    action="organization.suspended",
                    resource_type="organization",
                    resource_id=str(organization_id),
                    created_at=datetime.now(UTC),
                )
            )
        return result

    async def reactivate_organization(
        self, organization_id: uuid.UUID, actor_id: uuid.UUID
    ) -> OrganizationModel | None:
        result = await self._org_repo.update_status(organization_id, OrgStatus.ACTIVE.value)
        if result:
            await self._audit_repo.record(
                AuditLogModel(
                    id=uuid.uuid4(),
                    organization_id=organization_id,
                    actor_id=actor_id,
                    actor_type=ActorType.USER.value,
                    action="organization.reactivated",
                    resource_type="organization",
                    resource_id=str(organization_id),
                    created_at=datetime.now(UTC),
                )
            )
        return result
