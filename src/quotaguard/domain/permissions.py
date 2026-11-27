"""Role-to-permission mapping and authorization policies."""

from quotaguard.domain.enums import PermissionCode, RoleType

ROLE_PERMISSIONS: dict[RoleType, set[PermissionCode]] = {
    RoleType.SUPER_ADMIN: set(PermissionCode),
    RoleType.PLATFORM_OPERATOR: {
        PermissionCode.ORGANIZATIONS_CREATE,
        PermissionCode.ORGANIZATIONS_READ,
        PermissionCode.ORGANIZATIONS_UPDATE,
        PermissionCode.ORGANIZATIONS_SUSPEND,
        PermissionCode.PLANS_READ,
        PermissionCode.PLANS_UPDATE,
        PermissionCode.USAGE_READ,
        PermissionCode.AUDIT_LOGS_READ,
    },
    RoleType.ORGANIZATION_OWNER: {
        PermissionCode.ORGANIZATIONS_READ,
        PermissionCode.ORGANIZATIONS_UPDATE,
        PermissionCode.API_KEYS_CREATE,
        PermissionCode.API_KEYS_READ,
        PermissionCode.API_KEYS_ROTATE,
        PermissionCode.API_KEYS_REVOKE,
        PermissionCode.USAGE_READ,
        PermissionCode.PLANS_READ,
        PermissionCode.AUDIT_LOGS_READ,
        PermissionCode.QUOTES_READ,
    },
    RoleType.ORGANIZATION_ADMIN: {
        PermissionCode.ORGANIZATIONS_READ,
        PermissionCode.API_KEYS_CREATE,
        PermissionCode.API_KEYS_READ,
        PermissionCode.API_KEYS_ROTATE,
        PermissionCode.API_KEYS_REVOKE,
        PermissionCode.USAGE_READ,
        PermissionCode.PLANS_READ,
        PermissionCode.AUDIT_LOGS_READ,
        PermissionCode.QUOTES_READ,
    },
    RoleType.DEVELOPER: {
        PermissionCode.API_KEYS_READ,
        PermissionCode.USAGE_READ,
        PermissionCode.PLANS_READ,
        PermissionCode.QUOTES_READ,
    },
    RoleType.READ_ONLY_AUDITOR: {
        PermissionCode.ORGANIZATIONS_READ,
        PermissionCode.API_KEYS_READ,
        PermissionCode.USAGE_READ,
        PermissionCode.PLANS_READ,
        PermissionCode.AUDIT_LOGS_READ,
    },
}


def get_permissions_for_roles(roles: list[RoleType]) -> set[PermissionCode]:
    """Resolve union of permissions granted by a set of assigned roles."""
    permissions: set[PermissionCode] = set()
    for role in roles:
        permissions.update(ROLE_PERMISSIONS.get(role, set()))
    return permissions
