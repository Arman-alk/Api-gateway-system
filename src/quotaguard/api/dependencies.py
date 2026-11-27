"""FastAPI dependency injection: DB sessions, Redis, Auth, RBAC."""

import logging
import uuid
from typing import Annotated, Any

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from quotaguard.core.config import Settings, get_settings
from quotaguard.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    InfrastructureUnavailableError,
)
from quotaguard.domain.enums import PermissionCode
from quotaguard.infrastructure.database import get_db_session
from quotaguard.infrastructure.redis import get_redis_client
from quotaguard.repositories.postgres import (
    PostgresApiKeyRepository,
)
from quotaguard.services.auth_service import AdminPrincipal, ApiPrincipal, AuthService
from quotaguard.services.rbac_service import RbacService

logger = logging.getLogger(__name__)

http_bearer = HTTPBearer(auto_error=False)

# Type aliases for injected dependencies
DBSession = Annotated[AsyncSession, Depends(get_db_session)]
AppSettings = Annotated[Settings, Depends(get_settings)]
RedisClient = Annotated[Any, Depends(get_redis_client)]


async def get_auth_service(
    db: DBSession,
    settings: AppSettings,
) -> AuthService:
    """Construct AuthService with scoped repository."""
    key_repo = PostgresApiKeyRepository(db)
    return AuthService(api_key_repo=key_repo, settings=settings)


async def get_current_api_principal(
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    auth_service: AuthService = Depends(get_auth_service),
) -> ApiPrincipal:
    """Extract and verify API key from X-API-Key header."""
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="X-API-Key header is required.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    try:
        return await auth_service.authenticate_api_key(x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=exc.message,
            headers={"WWW-Authenticate": "ApiKey"},
        ) from exc
    except InfrastructureUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=exc.message,
        ) from exc


async def get_current_admin(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(http_bearer)] = None,
    auth_service: AuthService = Depends(get_auth_service),
) -> AdminPrincipal:
    """Extract and verify JWT Bearer token for admin endpoints."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return auth_service.authenticate_jwt(credentials.credentials)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=exc.message,
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def require_permission(permission: PermissionCode) -> Any:
    """Return a FastAPI dependency that enforces a specific permission."""

    async def dependency(
        principal: AdminPrincipal = Depends(get_current_admin),
    ) -> AdminPrincipal:
        try:
            RbacService.check_permission(principal.roles, permission)
        except AuthorizationError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=exc.message,
            ) from exc
        return principal

    return Depends(dependency)


def require_same_tenant(organization_id: uuid.UUID) -> Any:
    """Return a FastAPI dependency enforcing tenant boundary for a specific resource org."""

    async def dependency(
        principal: AdminPrincipal = Depends(get_current_admin),
    ) -> AdminPrincipal:
        is_platform = RbacService.is_platform_role(principal.roles)
        try:
            RbacService.assert_same_tenant(
                principal.organization_id,
                organization_id,
                is_platform_role=is_platform,
            )
        except AuthorizationError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=exc.message,
            ) from exc
        return principal

    return Depends(dependency)
