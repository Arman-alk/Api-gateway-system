"""End-to-end integration test verifying seed data, admin authentication, and quote generation."""

import uuid
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from quotaguard.core.security import hash_password, verify_password
from quotaguard.domain.enums import PlanTier, RoleType
from quotaguard.infrastructure.models import (
    RoleModel,
    SubscriptionPlanModel,
    UserModel,
    UserRoleModel,
)


@pytest.mark.asyncio
class TestSeedAndE2EWorkflow:
    """Verify seed data models, admin login, and end-to-end API access."""

    async def test_seed_plans_and_admin_user(self, db_session: AsyncSession) -> None:
        """Verify that subscription plans, roles, permissions,
        and admin users can be seeded and used."""

        now = datetime.now(UTC)

        plans_data = [
            {
                "tier": PlanTier.FREE.value,
                "name": "Free Tier",
                "rps": 2,
                "rpm": 60,
                "quota": 10_000,
                "burst": 5,
            },
            {
                "tier": PlanTier.STARTER.value,
                "name": "Starter",
                "rps": 10,
                "rpm": 400,
                "quota": 100_000,
                "burst": 20,
            },
            {
                "tier": PlanTier.PRO.value,
                "name": "Pro",
                "rps": 50,
                "rpm": 2_000,
                "quota": 1_000_000,
                "burst": 100,
            },
            {
                "tier": PlanTier.ENTERPRISE.value,
                "name": "Enterprise",
                "rps": 200,
                "rpm": 8_000,
                "quota": 10_000_000,
                "burst": 500,
            },
        ]
        for p in plans_data:
            stmt = select(SubscriptionPlanModel).where(SubscriptionPlanModel.tier == p["tier"])
            res = await db_session.execute(stmt)
            if res.scalar_one_or_none() is None:
                plan = SubscriptionPlanModel(
                    id=uuid.uuid4(),
                    tier=p["tier"],
                    name=p["name"],
                    rps_limit=p["rps"],
                    rpm_limit=p["rpm"],
                    monthly_quota=p["quota"],
                    burst_capacity=p["burst"],
                    is_active=True,
                    created_at=now,
                    updated_at=now,
                )
                db_session.add(plan)

        # 2. Seed Super Admin Role (Idempotent)
        stmt_role = select(RoleModel).where(RoleModel.name == RoleType.SUPER_ADMIN.value)
        res_role = await db_session.execute(stmt_role)
        admin_role = res_role.scalar_one_or_none()
        if admin_role is None:
            admin_role = RoleModel(
                id=uuid.uuid4(),
                name=RoleType.SUPER_ADMIN.value,
                description="Full platform control",
                is_system_role=True,
                created_at=now,
            )
            db_session.add(admin_role)

        # 3. Seed Super Admin User (Idempotent)
        admin_pass = "Admin@1234!"
        stmt_user = select(UserModel).where(UserModel.email == "admin@quotaguard.local")
        res_user = await db_session.execute(stmt_user)
        admin_user = res_user.scalar_one_or_none()
        if admin_user is None:
            admin_user = UserModel(
                id=uuid.uuid4(),
                organization_id=None,
                email="admin@quotaguard.local",
                password_hash=hash_password(admin_pass),
                full_name="Super Administrator",
                is_active=True,
                created_at=now,
                updated_at=now,
            )
            db_session.add(admin_user)
            await db_session.flush()

            # Link role
            user_role = UserRoleModel(
                user_id=admin_user.id,
                role_id=admin_role.id,
                organization_id=None,
            )
            db_session.add(user_role)
        await db_session.commit()

        # 4. Verify password check
        assert verify_password("Admin@1234!", admin_user.password_hash)
        assert not verify_password("WrongPassword!", admin_user.password_hash)

        # 5. Test Admin Login via FastAPI Test Client
        from quotaguard.infrastructure.database import get_db_session
        from quotaguard.main import app

        # Override DB dependency to use the test session
        app.dependency_overrides[get_db_session] = lambda: db_session

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            login_resp = await client.post(
                "/admin/auth/login",
                json={"email": "admin@quotaguard.local", "password": "Admin@1234!"},
            )
            assert login_resp.status_code == 200
            token_data = login_resp.json()
            assert "access_token" in token_data
            token = token_data["access_token"]

            headers = {"Authorization": f"Bearer {token}"}

            # 6. Call protected admin endpoint to create an organization
            create_org_resp = await client.post(
                "/admin/organizations",
                headers=headers,
                json={"name": "Test Org", "slug": "test-org", "plan_tier": "FREE"},
            )
            assert create_org_resp.status_code == 201
            org_data = create_org_resp.json()
            assert org_data["name"] == "Test Org"
            assert org_data["slug"] == "test-org"

            # 7. Create an API key for the organization
            org_id = org_data["id"]
            create_key_resp = await client.post(
                f"/admin/organizations/{org_id}/keys",
                headers=headers,
                json={
                    "name": "Production Key",
                },
            )
            assert create_key_resp.status_code == 201
            key_data = create_key_resp.json()
            assert "plaintext_key" in key_data
            plaintext_key = key_data["plaintext_key"]
            assert plaintext_key.startswith("qg_live_")

            # 8. Use the newly created API Key to query /v1/quote
            from test_rate_limiter import FakeRedisWithScript

            from quotaguard.infrastructure.redis import get_redis_client

            fake_redis = FakeRedisWithScript()
            app.dependency_overrides[get_redis_client] = lambda: fake_redis

            quote_resp = await client.get(
                "/v1/quote",
                headers={"X-API-Key": plaintext_key},
            )
            assert quote_resp.status_code == 200
            quote_json = quote_resp.json()
            assert "quote" in quote_json
            assert "author" in quote_json
            assert "RateLimit-Limit" in quote_resp.headers
            assert "RateLimit-Remaining" in quote_resp.headers

        # Cleanup overrides
        app.dependency_overrides.clear()
