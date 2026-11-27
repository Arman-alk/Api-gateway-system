"""Unit and integration tests for security, cryptography, and repositories."""

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from quotaguard.core.config import Settings
from quotaguard.core.security import (
    create_jwt_token,
    decode_jwt_token,
    generate_api_key,
    hash_api_key_secret,
    hash_password,
    parse_api_key,
    verify_api_key_secret,
    verify_password,
)
from quotaguard.domain.enums import KeyStatus, RoleType
from quotaguard.infrastructure.models import ApiKeyModel, OrganizationModel
from quotaguard.repositories.postgres import (
    PostgresApiKeyRepository,
    PostgresOrganizationRepository,
)


class TestCryptographicSecurity:
    """Validate cryptographic guarantees: CSPRNG entropy, HMAC-SHA256, and timing defense."""

    def test_api_key_generation_and_format(self) -> None:
        plaintext_key, key_id, prefix, secret = generate_api_key()

        assert plaintext_key.startswith("qg_live_")
        assert len(key_id) == 12
        assert prefix == f"qg_live_{key_id}"
        assert plaintext_key == f"{prefix}_{secret}"
        # Ensure secret contains at least 32 bytes URL-safe entropy (~43 characters)
        assert len(secret) >= 40

    def test_parse_api_key(self) -> None:
        plaintext_key, key_id, prefix, secret = generate_api_key()
        parsed_key_id, parsed_secret = parse_api_key(plaintext_key)

        assert parsed_key_id == key_id
        assert parsed_secret == secret

    def test_parse_invalid_api_key(self) -> None:
        with pytest.raises(ValueError, match="Invalid API key format"):
            parse_api_key("malformed_key_without_prefix")

    def test_keyed_hmac_sha256_verification(self, test_settings: Settings) -> None:
        pepper = test_settings.quotaguard_key_pepper.get_secret_value()
        _, _, _, secret = generate_api_key()

        # Compute digest
        digest = hash_api_key_secret(secret, pepper)
        assert len(digest) == 64  # Hex-encoded SHA-256

        # Constant-time verification
        assert verify_api_key_secret(secret, digest, pepper) is True
        assert verify_api_key_secret("wrong_secret", digest, pepper) is False
        assert verify_api_key_secret(secret, digest, "wrong_pepper_12345678901234567890") is False

    def test_password_pbkdf2_hashing(self) -> None:
        raw_password = "SuperSecretPassword123!"
        hashed = hash_password(raw_password)

        assert "$" in hashed
        salt, dk = hashed.split("$")
        assert len(salt) == 32
        assert len(dk) == 64

        assert verify_password(raw_password, hashed) is True
        assert verify_password("IncorrectPassword!", hashed) is False

    def test_jwt_token_lifecycle(self, test_settings: Settings) -> None:
        secret = test_settings.jwt_secret_key.get_secret_value()
        claims = {
            "sub": str(uuid.uuid4()),
            "email": "admin@quotaguard.io",
            "roles": [RoleType.SUPER_ADMIN.value],
        }

        token = create_jwt_token(claims, secret)
        assert isinstance(token, str)
        assert len(token.split(".")) == 3

        decoded = decode_jwt_token(token, secret)
        assert decoded["sub"] == claims["sub"]
        assert decoded["email"] == claims["email"]
        assert RoleType.SUPER_ADMIN.value in decoded["roles"]


@pytest.mark.asyncio
class TestRepositoriesAndTenantScoping:
    """Validate data-access layer and tenant ownership isolation."""

    async def test_organization_crud(self, db_session: AsyncSession) -> None:
        repo = PostgresOrganizationRepository(db_session)
        org = OrganizationModel(
            id=uuid.uuid4(),
            name="Test Corp",
            slug=f"test-corp-{uuid.uuid4().hex[:6]}",
        )
        created = await repo.create(org)
        assert created.id == org.id

        fetched = await repo.get_by_id(org.id)
        assert fetched is not None
        assert fetched.name == "Test Corp"

        # Update status
        updated = await repo.update_status(org.id, "SUSPENDED")
        assert updated is not None
        assert updated.status == "SUSPENDED"

    async def test_api_key_tenant_isolation(
        self,
        db_session: AsyncSession,
        seeded_organization: OrganizationModel,
        test_settings: Settings,
    ) -> None:
        pepper = test_settings.quotaguard_key_pepper.get_secret_value()
        repo = PostgresApiKeyRepository(db_session)

        # Generate key for seeded org
        plaintext, key_id, prefix, secret = generate_api_key()
        secret_hash = hash_api_key_secret(secret, pepper)

        key_uuid = uuid.uuid4()
        api_key = ApiKeyModel(
            id=key_uuid,
            organization_id=seeded_organization.id,
            key_id=key_id,
            prefix=prefix,
            secret_hash=secret_hash,
            name="Production Key",
            status=KeyStatus.ACTIVE.value,
            created_at=datetime.now(UTC),
        )
        await repo.create(api_key)

        # Query by key_id
        fetched = await repo.get_by_key_id(key_id)
        assert fetched is not None
        assert fetched.id == key_uuid
        assert fetched.secret_hash == secret_hash

        # Verify tenant scoping: Same key queried with foreign org ID must return None
        foreign_org_id = uuid.uuid4()
        cross_tenant_query = await repo.get_by_id_and_org(key_uuid, foreign_org_id)
        assert cross_tenant_query is None, "Cross-tenant query must return None!"

        # Correct tenant query must succeed
        valid_tenant_query = await repo.get_by_id_and_org(key_uuid, seeded_organization.id)
        assert valid_tenant_query is not None
        assert valid_tenant_query.id == key_uuid
