"""Pytest global configuration and fixtures."""

import asyncio
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from quotaguard.core.config import AppEnv, Settings
from quotaguard.domain.enums import OrgStatus, PlanTier, SubscriptionStatus
from quotaguard.infrastructure.models import (
    Base,
    OrganizationModel,
    SubscriptionModel,
    SubscriptionPlanModel,
)


@pytest.fixture(scope="session")
def event_loop() -> Any:
    """Create an instance of the default event loop for each test case."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture(scope="session")
def test_settings() -> Settings:
    """Provide isolated settings for the test environment."""
    return Settings(
        app_name="QuotaGuardTest",
        app_env=AppEnv.TESTING,
        debug=True,
        quotaguard_key_pepper="test_pepper_at_least_32_characters_long_for_security_12345",  # type: ignore[arg-type]
        jwt_secret_key="test_jwt_secret_at_least_32_characters_long_for_security_12345",  # type: ignore[arg-type]
        database_url="sqlite+aiosqlite:///:memory:",
        redis_url="redis://localhost:6379/1",
    )


@pytest_asyncio.fixture(scope="session")
async def test_engine(test_settings: Settings) -> AsyncGenerator[AsyncEngine, None]:
    """Provide an in-memory SQLite async engine for lightning fast test execution."""
    engine = create_async_engine(
        test_settings.database_url,
        echo=False,
        future=True,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def db_session(test_engine: AsyncEngine) -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated, transactional database session for each test."""
    session_factory = async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    async with session_factory() as session:
        yield session
        await session.rollback()


class FakeRedis:
    """High-fidelity in-memory fake for Redis operations used in tests."""

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}
        self.streams: dict[str, list[dict[str, Any]]] = {}

    async def get(self, key: str) -> str | None:
        return self.data.get(key)

    async def set(self, key: str, value: Any, ex: int | None = None) -> bool:
        self.data[key] = str(value)
        return True

    async def delete(self, *keys: str) -> int:
        count = 0
        for k in keys:
            if k in self.data:
                del self.data[k]
                count += 1
        return count

    async def exists(self, *keys: str) -> int:
        return sum(1 for k in keys if k in self.data)

    async def ping(self) -> bool:
        return True

    async def incr(self, key: str) -> int:
        val = int(self.data.get(key, 0)) + 1
        self.data[key] = str(val)
        return val

    async def xadd(
        self,
        stream: str,
        fields: dict[str, Any],
        id: str = "*",
        maxlen: int | None = None,
        approximate: bool = False,
    ) -> str:
        if stream not in self.streams:
            self.streams[stream] = []
        event_id = f"{int(datetime.now(UTC).timestamp() * 1000)}-{len(self.streams[stream])}"
        self.streams[stream].append({"id": event_id, "fields": fields})
        return event_id

    async def close(self) -> None:
        pass


@pytest.fixture
def fake_redis() -> FakeRedis:
    """Return an active FakeRedis instance."""
    return FakeRedis()


@pytest_asyncio.fixture
async def seeded_organization(db_session: AsyncSession) -> OrganizationModel:
    """Fixture providing a persisted test organization with a FREE tier subscription."""
    org_id = uuid.uuid4()
    org = OrganizationModel(
        id=org_id,
        name="Acme Corp",
        slug=f"acme-{org_id.hex[:6]}",
        status=OrgStatus.ACTIVE.value,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    db_session.add(org)

    from sqlalchemy import select

    stmt = select(SubscriptionPlanModel).where(SubscriptionPlanModel.tier == PlanTier.FREE.value)
    res = await db_session.execute(stmt)
    plan = res.scalar_one_or_none()
    if plan is None:
        plan_id = uuid.uuid4()
        plan = SubscriptionPlanModel(
            id=plan_id,
            tier=PlanTier.FREE.value,
            name="Free Tier",
            rps_limit=5,
            rpm_limit=60,
            monthly_quota=10_000,
            burst_capacity=10,
            is_active=True,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        db_session.add(plan)
        await db_session.flush()

    now = datetime.now(UTC)
    later = now + timedelta(days=30)
    sub = SubscriptionModel(
        id=uuid.uuid4(),
        organization_id=org_id,
        plan_id=plan.id,
        status=SubscriptionStatus.ACTIVE.value,
        current_period_start=now,
        current_period_end=later,
        created_at=now,
        updated_at=now,
    )
    db_session.add(sub)
    await db_session.commit()
    return org
