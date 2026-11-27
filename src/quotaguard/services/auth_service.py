"""Authentication service: API key resolution, JWT verification, and principal building."""

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

import jwt

from quotaguard.core.config import Settings
from quotaguard.core.exceptions import AuthenticationError
from quotaguard.core.security import (
    decode_jwt_token,
    parse_api_key,
    verify_api_key_secret,
)
from quotaguard.domain.enums import KeyStatus, RoleType
from quotaguard.infrastructure.models import ApiKeyModel
from quotaguard.repositories.interfaces import IApiKeyRepository

logger = logging.getLogger(__name__)


class ApiPrincipal:
    """Authenticated API key principal carrying organization and key context."""

    def __init__(
        self,
        organization_id: uuid.UUID,
        key_id: str,
        key_uuid: uuid.UUID,
        roles: list[RoleType],
    ) -> None:
        self.organization_id = organization_id
        self.key_id = key_id
        self.key_uuid = key_uuid
        self.roles = roles


class AdminPrincipal:
    """Authenticated admin user principal decoded from JWT."""

    def __init__(
        self,
        user_id: uuid.UUID,
        email: str,
        roles: list[RoleType],
        organization_id: uuid.UUID | None,
    ) -> None:
        self.user_id = user_id
        self.email = email
        self.roles = roles
        self.organization_id = organization_id


class AuthService:
    """Handles API key and JWT token authentication."""

    def __init__(
        self,
        api_key_repo: IApiKeyRepository,
        settings: Settings,
    ) -> None:
        self._key_repo = api_key_repo
        self._settings = settings

    async def authenticate_api_key(self, raw_key: str) -> ApiPrincipal:
        """Resolve, verify, and return a principal for the given API key string.

        Flow:
          1. Parse key_id and secret from structured key string.
          2. Load key record from repository.
          3. Constant-time HMAC-SHA256 verification.
          4. Status & expiry lifecycle checks (fail-closed on REVOKED/EXPIRED).
        """
        try:
            key_id, secret = parse_api_key(raw_key)
        except ValueError as err:
            raise AuthenticationError("Malformed API key format.") from err

        key_record = await self._key_repo.get_by_key_id(key_id)
        if key_record is None:
            logger.warning("API key lookup miss", extra={"key_id": key_id})
            raise AuthenticationError("Invalid API key.")

        # Constant-time HMAC verification
        pepper = self._settings.quotaguard_key_pepper.get_secret_value()
        if not verify_api_key_secret(secret, key_record.secret_hash, pepper):
            logger.warning("API key HMAC mismatch", extra={"key_id": key_id})
            raise AuthenticationError("Invalid API key.")

        # Lifecycle status check
        self._assert_key_active(key_record)

        return ApiPrincipal(
            organization_id=key_record.organization_id,
            key_id=key_record.key_id,
            key_uuid=key_record.id,
            roles=[RoleType.DEVELOPER],
        )

    def authenticate_jwt(self, token: str) -> AdminPrincipal:
        """Decode and validate a signed JWT token, returning an admin principal."""
        try:
            secret = self._settings.jwt_secret_key.get_secret_value()
            payload: dict[str, Any] = decode_jwt_token(
                token, secret, self._settings.jwt_algorithm
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("JWT token has expired.") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(f"Invalid JWT token: {exc}") from exc

        try:
            user_id = uuid.UUID(payload["sub"])
            email: str = payload["email"]
            raw_roles: list[str] = payload.get("roles", [])
            roles = [RoleType(r) for r in raw_roles]
            org_id_raw: str | None = payload.get("organization_id")
            organization_id = uuid.UUID(org_id_raw) if org_id_raw else None
        except (KeyError, ValueError) as exc:
            raise AuthenticationError(f"Malformed JWT claims: {exc}") from exc

        return AdminPrincipal(
            user_id=user_id,
            email=email,
            roles=roles,
            organization_id=organization_id,
        )

    @staticmethod
    def _assert_key_active(key: ApiKeyModel) -> None:
        """Enforce API key lifecycle: REVOKED and EXPIRED keys are always rejected."""
        now = datetime.now(UTC)

        if key.status == KeyStatus.REVOKED.value:
            raise AuthenticationError("This API key has been revoked.")

        if key.status == KeyStatus.EXPIRED.value:
            raise AuthenticationError("This API key has expired.")

        if key.expires_at and key.expires_at < now:
            raise AuthenticationError("This API key has passed its expiry date.")

        # ROTATING keys: accept only during the overlap grace window
        if key.status == KeyStatus.ROTATING.value:
            if key.overlap_until and key.overlap_until < now:
                raise AuthenticationError(
                    "This API key rotation grace period has ended. Use the new key."
                )
