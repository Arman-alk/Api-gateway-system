"""API key lifecycle service: generation, rotation, and revocation."""

import logging
import uuid
from datetime import UTC, datetime, timedelta

from quotaguard.core.config import Settings
from quotaguard.core.exceptions import ConflictError, NotFoundError
from quotaguard.core.security import generate_api_key, hash_api_key_secret
from quotaguard.domain.enums import ActorType, KeyStatus
from quotaguard.infrastructure.models import ApiKeyModel, AuditLogModel
from quotaguard.repositories.interfaces import IApiKeyRepository, IAuditLogRepository

logger = logging.getLogger(__name__)


class KeyCreationResult:
    """Carries the plaintext key shown ONCE to the caller."""

    def __init__(self, plaintext_key: str, api_key: ApiKeyModel) -> None:
        self.plaintext_key = plaintext_key
        self.api_key = api_key


class KeyService:
    """Manages the full API key lifecycle with zero-downtime rotation."""

    def __init__(
        self,
        key_repo: IApiKeyRepository,
        audit_repo: IAuditLogRepository,
        settings: Settings,
    ) -> None:
        self._key_repo = key_repo
        self._audit_repo = audit_repo
        self._settings = settings

    async def create_key(
        self,
        organization_id: uuid.UUID,
        name: str,
        actor_id: uuid.UUID,
        expires_in_days: int | None = None,
    ) -> KeyCreationResult:
        """Generate a 256-bit CSPRNG key, hash it, and persist the record.

        The plaintext key is returned ONCE and never stored.
        """
        plaintext, key_id, prefix, secret = generate_api_key()
        pepper = self._settings.quotaguard_key_pepper.get_secret_value()
        secret_hash = hash_api_key_secret(secret, pepper)

        expires_at = None
        if expires_in_days:
            expires_at = datetime.now(UTC) + timedelta(days=expires_in_days)

        api_key = ApiKeyModel(
            id=uuid.uuid4(),
            organization_id=organization_id,
            key_id=key_id,
            prefix=prefix,
            secret_hash=secret_hash,
            name=name,
            status=KeyStatus.ACTIVE.value,
            expires_at=expires_at,
            created_at=datetime.now(UTC),
        )
        created = await self._key_repo.create(api_key)

        await self._audit_repo.record(
            AuditLogModel(
                id=uuid.uuid4(),
                organization_id=organization_id,
                actor_id=actor_id,
                actor_type=ActorType.USER.value,
                action="api_key.created",
                resource_type="api_key",
                resource_id=str(created.id),
                after_state={"key_id": key_id, "name": name, "prefix": prefix},
                created_at=datetime.now(UTC),
            )
        )
        logger.info("API key created", extra={"key_id": key_id, "org": str(organization_id)})
        return KeyCreationResult(plaintext_key=plaintext, api_key=created)

    async def rotate_key(
        self,
        key_uuid: uuid.UUID,
        organization_id: uuid.UUID,
        actor_id: uuid.UUID,
        grace_period_seconds: int | None = None,
    ) -> KeyCreationResult:
        """Zero-downtime rotation: old key enters ROTATING with overlap window.

        A new key is created with ACTIVE status.
        State Machine: ACTIVE → ROTATING (old) + new ACTIVE key created.
        """
        old_key = await self._key_repo.get_by_id_and_org(key_uuid, organization_id)
        if old_key is None:
            raise NotFoundError(f"API key {key_uuid} not found in this organization.")
        if old_key.status not in (KeyStatus.ACTIVE.value,):
            raise ConflictError(
                f"Cannot rotate a key with status '{old_key.status}'. "
                "Only ACTIVE keys can be rotated."
            )

        # Determine overlap window
        grace = grace_period_seconds or self._settings.rate_limit_default_grace_period_seconds
        overlap_until = datetime.now(UTC) + timedelta(seconds=grace)

        # Mark old key as ROTATING
        await self._key_repo.update_status(
            key_uuid, KeyStatus.ROTATING.value, overlap_until=overlap_until
        )

        # Create new ACTIVE replacement key
        result = await self.create_key(organization_id, old_key.name, actor_id)

        await self._audit_repo.record(
            AuditLogModel(
                id=uuid.uuid4(),
                organization_id=organization_id,
                actor_id=actor_id,
                actor_type=ActorType.USER.value,
                action="api_key.rotated",
                resource_type="api_key",
                resource_id=str(key_uuid),
                before_state={"status": "ACTIVE"},
                after_state={
                    "status": "ROTATING",
                    "overlap_until": overlap_until.isoformat(),
                    "new_key_id": result.api_key.key_id,
                },
                created_at=datetime.now(UTC),
            )
        )
        logger.info("API key rotated", extra={"old_key_uuid": str(key_uuid)})
        return result

    async def revoke_key(
        self,
        key_uuid: uuid.UUID,
        organization_id: uuid.UUID,
        actor_id: uuid.UUID,
    ) -> None:
        """Immediately revoke a key (ACTIVE or ROTATING → REVOKED).

        After revocation the cache entry must be purged by the caller.
        """
        key = await self._key_repo.get_by_id_and_org(key_uuid, organization_id)
        if key is None:
            raise NotFoundError(f"API key {key_uuid} not found.")
        if key.status == KeyStatus.REVOKED.value:
            raise ConflictError("This API key is already revoked.")

        await self._key_repo.update_status(
            key_uuid,
            KeyStatus.REVOKED.value,
            revoked_at=datetime.now(UTC),
        )
        await self._audit_repo.record(
            AuditLogModel(
                id=uuid.uuid4(),
                organization_id=organization_id,
                actor_id=actor_id,
                actor_type=ActorType.USER.value,
                action="api_key.revoked",
                resource_type="api_key",
                resource_id=str(key_uuid),
                before_state={"status": key.status},
                after_state={"status": "REVOKED"},
                created_at=datetime.now(UTC),
            )
        )
        logger.warning("API key revoked", extra={"key_uuid": str(key_uuid)})
