"""Security tests: invalid keys, revoked keys, cross-tenant isolation, privilege escalation."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from quotaguard.core.config import Settings
from quotaguard.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
)
from quotaguard.core.security import generate_api_key, hash_api_key_secret
from quotaguard.domain.enums import PermissionCode, RoleType
from quotaguard.infrastructure.models import ApiKeyModel, OrganizationModel
from quotaguard.repositories.postgres import (
    PostgresApiKeyRepository,
    PostgresAuditLogRepository,
)
from quotaguard.services.auth_service import AuthService
from quotaguard.services.key_service import KeyService
from quotaguard.services.rbac_service import RbacService


@pytest.mark.asyncio
class TestApiKeySecurityGuarantees:
    """Verify fail-closed authentication behavior for all invalid key states."""

    async def _make_key(
        self,
        db: AsyncSession,
        org_id: uuid.UUID,
        settings: Settings,
        status: str = "ACTIVE",
        expires_at: datetime | None = None,
        overlap_until: datetime | None = None,
    ) -> tuple[str, ApiKeyModel]:
        """Helper: generate, persist, and return an API key in a given state."""
        plaintext, key_id, prefix, secret = generate_api_key()
        pepper = settings.quotaguard_key_pepper.get_secret_value()
        api_key = ApiKeyModel(
            id=uuid.uuid4(),
            organization_id=org_id,
            key_id=key_id,
            prefix=prefix,
            secret_hash=hash_api_key_secret(secret, pepper),
            name="Test Key",
            status=status,
            expires_at=expires_at,
            overlap_until=overlap_until,
            created_at=datetime.now(UTC),
        )
        db.add(api_key)
        await db.commit()
        return plaintext, api_key

    async def test_valid_active_key_succeeds(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        plaintext, _ = await self._make_key(db_session, seeded_organization.id, test_settings)
        key_repo = PostgresApiKeyRepository(db_session)
        svc = AuthService(api_key_repo=key_repo, settings=test_settings)
        principal = await svc.authenticate_api_key(plaintext)
        assert principal.organization_id == seeded_organization.id

    async def test_revoked_key_raises_authentication_error(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        plaintext, _ = await self._make_key(
            db_session, seeded_organization.id, test_settings, status="REVOKED"
        )
        key_repo = PostgresApiKeyRepository(db_session)
        svc = AuthService(api_key_repo=key_repo, settings=test_settings)
        with pytest.raises(AuthenticationError, match="revoked"):
            await svc.authenticate_api_key(plaintext)

    async def test_expired_key_raises_authentication_error(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        past = datetime.now(UTC) - timedelta(hours=1)
        plaintext, _ = await self._make_key(
            db_session, seeded_organization.id, test_settings, status="EXPIRED", expires_at=past
        )
        key_repo = PostgresApiKeyRepository(db_session)
        svc = AuthService(api_key_repo=key_repo, settings=test_settings)
        with pytest.raises(AuthenticationError):
            await svc.authenticate_api_key(plaintext)

    async def test_wrong_secret_raises_authentication_error(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        _, api_key = await self._make_key(db_session, seeded_organization.id, test_settings)
        # Craft a key with valid key_id but wrong secret
        forged_key = f"qg_live_{api_key.key_id}_wrongsecret1234567890abcdefXYZ"
        key_repo = PostgresApiKeyRepository(db_session)
        svc = AuthService(api_key_repo=key_repo, settings=test_settings)
        with pytest.raises(AuthenticationError):
            await svc.authenticate_api_key(forged_key)

    async def test_malformed_key_raises_authentication_error(
        self, db_session: AsyncSession, test_settings: Settings
    ) -> None:
        key_repo = PostgresApiKeyRepository(db_session)
        svc = AuthService(api_key_repo=key_repo, settings=test_settings)
        with pytest.raises(AuthenticationError):
            await svc.authenticate_api_key("not_a_valid_key")

    async def test_rotating_key_accepted_in_overlap_window(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        future_overlap = datetime.now(UTC) + timedelta(hours=24)
        plaintext, _ = await self._make_key(
            db_session,
            seeded_organization.id,
            test_settings,
            status="ROTATING",
            overlap_until=future_overlap,
        )
        key_repo = PostgresApiKeyRepository(db_session)
        svc = AuthService(api_key_repo=key_repo, settings=test_settings)
        principal = await svc.authenticate_api_key(plaintext)
        assert principal.organization_id == seeded_organization.id

    async def test_rotating_key_rejected_after_overlap_expires(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        past_overlap = datetime.now(UTC) - timedelta(seconds=1)
        plaintext, _ = await self._make_key(
            db_session,
            seeded_organization.id,
            test_settings,
            status="ROTATING",
            overlap_until=past_overlap,
        )
        key_repo = PostgresApiKeyRepository(db_session)
        svc = AuthService(api_key_repo=key_repo, settings=test_settings)
        with pytest.raises(AuthenticationError, match="rotation grace period"):
            await svc.authenticate_api_key(plaintext)


@pytest.mark.asyncio
class TestCrossTenantIsolation:
    """Verify that tenant boundary enforcement is watertight."""

    async def test_cross_tenant_key_read_blocked(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        """An API key UUID queried with a different organization_id must return None."""
        plaintext, key_id, prefix, secret = generate_api_key()
        pepper = test_settings.quotaguard_key_pepper.get_secret_value()
        key_uuid = uuid.uuid4()
        api_key = ApiKeyModel(
            id=key_uuid,
            organization_id=seeded_organization.id,
            key_id=key_id,
            prefix=prefix,
            secret_hash=hash_api_key_secret(secret, pepper),
            name="Org A key",
            status="ACTIVE",
            created_at=datetime.now(UTC),
        )
        db_session.add(api_key)
        await db_session.commit()

        key_repo = PostgresApiKeyRepository(db_session)
        foreign_org_id = uuid.uuid4()

        result = await key_repo.get_by_id_and_org(key_uuid, foreign_org_id)
        assert result is None, "Cross-tenant query MUST return None"

        own_result = await key_repo.get_by_id_and_org(key_uuid, seeded_organization.id)
        assert own_result is not None


@pytest.mark.asyncio
class TestRbacPolicyEnforcement:
    """Verify RBAC permission resolution and privilege escalation prevention."""

    def test_super_admin_has_all_permissions(self) -> None:
        roles = [RoleType.SUPER_ADMIN]
        for perm in PermissionCode:
            assert RbacService.has_permission(roles, perm), f"SUPER_ADMIN missing: {perm}"

    def test_developer_cannot_suspend_organization(self) -> None:
        roles = [RoleType.DEVELOPER]
        with pytest.raises(AuthorizationError):
            RbacService.check_permission(roles, PermissionCode.ORGANIZATIONS_SUSPEND)

    def test_developer_cannot_revoke_keys(self) -> None:
        roles = [RoleType.DEVELOPER]
        with pytest.raises(AuthorizationError):
            RbacService.check_permission(roles, PermissionCode.API_KEYS_REVOKE)

    def test_read_only_auditor_has_no_mutation_permissions(self) -> None:
        roles = [RoleType.READ_ONLY_AUDITOR]
        mutating_perms = [
            PermissionCode.ORGANIZATIONS_CREATE,
            PermissionCode.ORGANIZATIONS_SUSPEND,
            PermissionCode.API_KEYS_CREATE,
            PermissionCode.API_KEYS_ROTATE,
            PermissionCode.API_KEYS_REVOKE,
            PermissionCode.PLANS_UPDATE,
        ]
        for perm in mutating_perms:
            assert not RbacService.has_permission(roles, perm), (
                f"READ_ONLY_AUDITOR should NOT have {perm}"
            )

    def test_tenant_isolation_blocks_cross_org_access(self) -> None:
        org_a = uuid.uuid4()
        org_b = uuid.uuid4()
        with pytest.raises(AuthorizationError, match="isolation"):
            RbacService.assert_same_tenant(org_a, org_b, is_platform_role=False)

    def test_platform_role_bypasses_tenant_check(self) -> None:
        org_a = uuid.uuid4()
        org_b = uuid.uuid4()
        # Should NOT raise
        RbacService.assert_same_tenant(org_a, org_b, is_platform_role=True)

    def test_is_platform_role_detection(self) -> None:
        assert RbacService.is_platform_role([RoleType.SUPER_ADMIN]) is True
        assert RbacService.is_platform_role([RoleType.PLATFORM_OPERATOR]) is True
        assert RbacService.is_platform_role([RoleType.DEVELOPER]) is False
        assert RbacService.is_platform_role([RoleType.ORGANIZATION_OWNER]) is False


@pytest.mark.asyncio
class TestKeyLifecycle:
    """Test zero-downtime rotation and emergency revocation state machine."""

    async def test_key_rotation_creates_new_active_key(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        key_repo = PostgresApiKeyRepository(db_session)
        audit_repo = PostgresAuditLogRepository(db_session)
        svc = KeyService(key_repo, audit_repo, test_settings)

        # Create a key first
        actor_id = uuid.uuid4()
        result = await svc.create_key(seeded_organization.id, "My Key", actor_id)
        original_uuid = result.api_key.id

        # Rotate it
        rotation_result = await svc.rotate_key(
            key_uuid=original_uuid,
            organization_id=seeded_organization.id,
            actor_id=actor_id,
            grace_period_seconds=3600,
        )

        # New key is ACTIVE
        assert rotation_result.api_key.status == "ACTIVE"
        assert rotation_result.api_key.id != original_uuid

        # Old key is ROTATING
        old = await key_repo.get_by_id_and_org(original_uuid, seeded_organization.id)
        assert old is not None
        assert old.status == "ROTATING"
        assert old.overlap_until is not None

    async def test_revoke_key_immediately(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        key_repo = PostgresApiKeyRepository(db_session)
        audit_repo = PostgresAuditLogRepository(db_session)
        svc = KeyService(key_repo, audit_repo, test_settings)

        actor_id = uuid.uuid4()
        result = await svc.create_key(seeded_organization.id, "Key To Revoke", actor_id)
        key_uuid = result.api_key.id

        await svc.revoke_key(key_uuid, seeded_organization.id, actor_id)
        revoked = await key_repo.get_by_id_and_org(key_uuid, seeded_organization.id)

        assert revoked is not None
        assert revoked.status == "REVOKED"
        assert revoked.revoked_at is not None

    async def test_double_revocation_raises_conflict(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        key_repo = PostgresApiKeyRepository(db_session)
        audit_repo = PostgresAuditLogRepository(db_session)
        svc = KeyService(key_repo, audit_repo, test_settings)

        actor_id = uuid.uuid4()
        result = await svc.create_key(seeded_organization.id, "Key Double Revoke", actor_id)
        await svc.revoke_key(result.api_key.id, seeded_organization.id, actor_id)

        with pytest.raises(ConflictError):
            await svc.revoke_key(result.api_key.id, seeded_organization.id, actor_id)
