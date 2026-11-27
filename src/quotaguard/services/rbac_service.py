"""Role-Based Access Control service and policy enforcement."""

import uuid
from typing import Any

from quotaguard.core.exceptions import AuthorizationError
from quotaguard.domain.enums import PermissionCode, RoleType
from quotaguard.domain.permissions import get_permissions_for_roles


class RbacService:
    """Evaluates permissions and enforces tenant isolation."""

    @staticmethod
    def check_permission(
        roles: list[RoleType],
        required: PermissionCode,
        context: dict[str, Any] | None = None,
    ) -> None:
        """Raise AuthorizationError if roles do not grant required permission."""
        granted = get_permissions_for_roles(roles)
        if required not in granted:
            raise AuthorizationError(
                f"Permission denied: '{required}' is not granted to your role(s).",
                {"required": required, "granted": sorted(granted)},
            )

    @staticmethod
    def assert_same_tenant(
        actor_org_id: uuid.UUID | None,
        resource_org_id: uuid.UUID,
        is_platform_role: bool = False,
    ) -> None:
        """Raise AuthorizationError when actor attempts cross-tenant access.

        Platform-level roles (SUPER_ADMIN, PLATFORM_OPERATOR) bypass tenant checks.
        """
        if is_platform_role:
            return
        if actor_org_id is None or actor_org_id != resource_org_id:
            raise AuthorizationError(
                "Tenant isolation violation: access to this resource is denied.",
                {
                    "actor_org_id": str(actor_org_id),
                    "resource_org_id": str(resource_org_id),
                },
            )

    @staticmethod
    def is_platform_role(roles: list[RoleType]) -> bool:
        """Return True if any assigned role is system-wide (not tenant-scoped)."""
        platform_roles = {RoleType.SUPER_ADMIN, RoleType.PLATFORM_OPERATOR}
        return bool(platform_roles.intersection(roles))

    @staticmethod
    def has_permission(roles: list[RoleType], permission: PermissionCode) -> bool:
        """Return True if roles collectively grant the given permission."""
        return permission in get_permissions_for_roles(roles)
