"""Domain enumerations for roles, permissions, key statuses, and plan tiers."""

from enum import StrEnum


class RoleType(StrEnum):
    SUPER_ADMIN = "SUPER_ADMIN"
    PLATFORM_OPERATOR = "PLATFORM_OPERATOR"
    ORGANIZATION_OWNER = "ORGANIZATION_OWNER"
    ORGANIZATION_ADMIN = "ORGANIZATION_ADMIN"
    DEVELOPER = "DEVELOPER"
    READ_ONLY_AUDITOR = "READ_ONLY_AUDITOR"


class PermissionCode(StrEnum):
    # Organizations
    ORGANIZATIONS_CREATE = "organizations:create"
    ORGANIZATIONS_READ = "organizations:read"
    ORGANIZATIONS_UPDATE = "organizations:update"
    ORGANIZATIONS_SUSPEND = "organizations:suspend"

    # API Keys
    API_KEYS_CREATE = "api_keys:create"
    API_KEYS_READ = "api_keys:read"
    API_KEYS_ROTATE = "api_keys:rotate"
    API_KEYS_REVOKE = "api_keys:revoke"

    # Usage & Analytics
    USAGE_READ = "usage:read"

    # Plans
    PLANS_READ = "plans:read"
    PLANS_UPDATE = "plans:update"

    # Audit Logs
    AUDIT_LOGS_READ = "audit_logs:read"

    # Quote API Access
    QUOTES_READ = "quotes:read"


class KeyStatus(StrEnum):
    ACTIVE = "ACTIVE"
    ROTATING = "ROTATING"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class PlanTier(StrEnum):
    FREE = "FREE"
    STARTER = "STARTER"
    PRO = "PRO"
    ENTERPRISE = "ENTERPRISE"


class OrgStatus(StrEnum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    DELETED = "DELETED"


class SubscriptionStatus(StrEnum):
    ACTIVE = "ACTIVE"
    CANCELED = "CANCELED"
    PAST_DUE = "PAST_DUE"


class ActorType(StrEnum):
    USER = "USER"
    API_KEY = "API_KEY"
    SYSTEM = "SYSTEM"
