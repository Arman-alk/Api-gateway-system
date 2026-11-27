"""Seed subscription plans and initial SUPER_ADMIN user

Revision ID: 0002_seed_plans_and_superadmin
Revises: 0001_initial_schema
Create Date: 2026-11-27 00:00:00.000000

Seeded data:
  - 4 subscription plan tiers: FREE, STARTER, PRO, ENTERPRISE
  - 6 system roles: SUPER_ADMIN, PLATFORM_OPERATOR, ORGANIZATION_OWNER,
                    ORGANIZATION_ADMIN, DEVELOPER, READ_ONLY_AUDITOR
  - All permission codes wired to their roles via role_permissions
  - 1 initial SUPER_ADMIN user (admin@quotaguard.local / Admin@1234!)
    Change this password immediately after first login.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002_seed_plans_and_superadmin"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# ---------------------------------------------------------------------------
# Helpers (inlined to avoid importing app code inside migrations)
# ---------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(UTC)


def _hash_password(password: str) -> str:
    """PBKDF2-HMAC-SHA256 with random salt — mirrors core/security.py."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${dk.hex()}"


# ---------------------------------------------------------------------------
# Seed data constants
# ---------------------------------------------------------------------------

# Subscription plans --------------------------------------------------------
PLANS = [
    {
        "id": str(uuid.UUID("00000000-0000-0000-0000-000000000001")),
        "tier": "FREE",
        "name": "Free Tier",
        "rps_limit": 2,
        "rpm_limit": 60,
        "monthly_quota": 10_000,
        "burst_capacity": 5,
    },
    {
        "id": str(uuid.UUID("00000000-0000-0000-0000-000000000002")),
        "tier": "STARTER",
        "name": "Starter",
        "rps_limit": 10,
        "rpm_limit": 400,
        "monthly_quota": 100_000,
        "burst_capacity": 20,
    },
    {
        "id": str(uuid.UUID("00000000-0000-0000-0000-000000000003")),
        "tier": "PRO",
        "name": "Pro",
        "rps_limit": 50,
        "rpm_limit": 2_000,
        "monthly_quota": 1_000_000,
        "burst_capacity": 100,
    },
    {
        "id": str(uuid.UUID("00000000-0000-0000-0000-000000000004")),
        "tier": "ENTERPRISE",
        "name": "Enterprise",
        "rps_limit": 200,
        "rpm_limit": 8_000,
        "monthly_quota": 10_000_000,
        "burst_capacity": 500,
    },
]

# System roles ---------------------------------------------------------------
ROLES = [
    {"id": str(uuid.UUID("10000000-0000-0000-0000-000000000001")), "name": "SUPER_ADMIN",          "description": "Full platform control across all organizations and plans."},
    {"id": str(uuid.UUID("10000000-0000-0000-0000-000000000002")), "name": "PLATFORM_OPERATOR",    "description": "Manage platform infrastructure; inspect system health."},
    {"id": str(uuid.UUID("10000000-0000-0000-0000-000000000003")), "name": "ORGANIZATION_OWNER",   "description": "Manage own organization, billing, keys, and users."},
    {"id": str(uuid.UUID("10000000-0000-0000-0000-000000000004")), "name": "ORGANIZATION_ADMIN",   "description": "Create/rotate/revoke keys; view tenant usage and audit logs."},
    {"id": str(uuid.UUID("10000000-0000-0000-0000-000000000005")), "name": "DEVELOPER",            "description": "View own API keys; read usage analytics; execute API requests."},
    {"id": str(uuid.UUID("10000000-0000-0000-0000-000000000006")), "name": "READ_ONLY_AUDITOR",    "description": "Read-only access to audit logs and usage metrics."},
]

# Permission codes -----------------------------------------------------------
PERMISSIONS = [
    # Organizations
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000001")), "code": "organizations:create",  "description": "Create a new organization"},
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000002")), "code": "organizations:read",    "description": "Read organization details"},
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000003")), "code": "organizations:update",  "description": "Update organization settings"},
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000004")), "code": "organizations:suspend", "description": "Suspend or reactivate an organization"},
    # API Keys
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000005")), "code": "api_keys:create",  "description": "Generate a new API key"},
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000006")), "code": "api_keys:read",    "description": "List and view API keys"},
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000007")), "code": "api_keys:rotate",  "description": "Initiate zero-downtime key rotation"},
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000008")), "code": "api_keys:revoke",  "description": "Immediately revoke an API key"},
    # Usage
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000009")), "code": "usage:read",       "description": "Read usage analytics and summaries"},
    # Plans
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000010")), "code": "plans:read",       "description": "Read subscription plan definitions"},
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000011")), "code": "plans:update",     "description": "Change an organization's subscription plan"},
    # Audit Logs
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000012")), "code": "audit_logs:read",  "description": "Read audit log entries"},
    # Quote API
    {"id": str(uuid.UUID("20000000-0000-0000-0000-000000000013")), "code": "quotes:read",      "description": "Access the protected /v1/quote endpoint"},
]

# Role → Permission mapping (mirrors domain/permissions.py ROLE_PERMISSIONS) -
_ROLE_ID = {r["name"]: r["id"] for r in ROLES}
_PERM_ID  = {p["code"]: p["id"] for p in PERMISSIONS}

ROLE_PERMISSIONS: list[dict[str, str]] = []

def _grant(role_name: str, *perm_codes: str) -> None:
    for code in perm_codes:
        ROLE_PERMISSIONS.append({"role_id": _ROLE_ID[role_name], "permission_id": _PERM_ID[code]})

# SUPER_ADMIN gets every permission
_grant("SUPER_ADMIN", *[p["code"] for p in PERMISSIONS])

_grant("PLATFORM_OPERATOR",
    "organizations:create", "organizations:read", "organizations:update", "organizations:suspend",
    "plans:read", "plans:update", "usage:read", "audit_logs:read",
)

_grant("ORGANIZATION_OWNER",
    "organizations:read", "organizations:update",
    "api_keys:create", "api_keys:read", "api_keys:rotate", "api_keys:revoke",
    "usage:read", "plans:read", "audit_logs:read", "quotes:read",
)

_grant("ORGANIZATION_ADMIN",
    "organizations:read",
    "api_keys:create", "api_keys:read", "api_keys:rotate", "api_keys:revoke",
    "usage:read", "plans:read", "audit_logs:read", "quotes:read",
)

_grant("DEVELOPER",
    "api_keys:read", "usage:read", "plans:read", "quotes:read",
)

_grant("READ_ONLY_AUDITOR",
    "organizations:read", "api_keys:read", "usage:read", "plans:read", "audit_logs:read",
)

# Initial SUPER_ADMIN user ---------------------------------------------------
_SUPER_ADMIN_ID   = str(uuid.UUID("ffffffff-0000-0000-0000-000000000001"))
_SUPER_ADMIN_ROLE = str(uuid.UUID("10000000-0000-0000-0000-000000000001"))

# Default password: Admin@1234!  — CHANGE THIS after first login.
_DEFAULT_PASSWORD  = "Admin@1234!"
_SUPER_ADMIN_EMAIL = "admin@quotaguard.local"


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------

def upgrade() -> None:
    now = _utcnow()

    conn = op.get_bind()

    # 1. Subscription plans (idempotent — skip if already present)
    existing_plans = conn.execute(sa.text("SELECT tier FROM subscription_plans")).fetchall()
    existing_tiers = {row[0] for row in existing_plans}

    plans_to_insert = [p for p in PLANS if p["tier"] not in existing_tiers]
    if plans_to_insert:
        op.bulk_insert(
            sa.table(
                "subscription_plans",
                sa.column("id"),
                sa.column("tier"),
                sa.column("name"),
                sa.column("rps_limit"),
                sa.column("rpm_limit"),
                sa.column("monthly_quota"),
                sa.column("burst_capacity"),
                sa.column("is_active"),
                sa.column("created_at"),
                sa.column("updated_at"),
            ),
            [
                {**p, "is_active": True, "created_at": now, "updated_at": now}
                for p in plans_to_insert
            ],
        )

    # 2. System roles (idempotent)
    existing_roles = conn.execute(sa.text("SELECT name FROM roles")).fetchall()
    existing_role_names = {row[0] for row in existing_roles}

    roles_to_insert = [r for r in ROLES if r["name"] not in existing_role_names]
    if roles_to_insert:
        op.bulk_insert(
            sa.table(
                "roles",
                sa.column("id"),
                sa.column("name"),
                sa.column("description"),
                sa.column("is_system_role"),
                sa.column("created_at"),
            ),
            [{**r, "is_system_role": True, "created_at": now} for r in roles_to_insert],
        )

    # 3. Permissions (idempotent)
    existing_perms = conn.execute(sa.text("SELECT code FROM permissions")).fetchall()
    existing_codes = {row[0] for row in existing_perms}

    perms_to_insert = [p for p in PERMISSIONS if p["code"] not in existing_codes]
    if perms_to_insert:
        op.bulk_insert(
            sa.table(
                "permissions",
                sa.column("id"),
                sa.column("code"),
                sa.column("description"),
                sa.column("created_at"),
            ),
            [{**p, "created_at": now} for p in perms_to_insert],
        )

    # 4. Role → Permission assignments (idempotent)
    existing_rp = conn.execute(
        sa.text("SELECT role_id::text, permission_id::text FROM role_permissions")
    ).fetchall()
    existing_rp_set = {(row[0], row[1]) for row in existing_rp}

    rp_to_insert = [
        rp for rp in ROLE_PERMISSIONS
        if (rp["role_id"], rp["permission_id"]) not in existing_rp_set
    ]
    if rp_to_insert:
        op.bulk_insert(
            sa.table(
                "role_permissions",
                sa.column("role_id"),
                sa.column("permission_id"),
            ),
            rp_to_insert,
        )

    # 5. Initial SUPER_ADMIN user (idempotent)
    existing_admin = conn.execute(
        sa.text("SELECT id FROM users WHERE email = :email"),
        {"email": _SUPER_ADMIN_EMAIL},
    ).fetchone()

    if existing_admin is None:
        password_hash = _hash_password(_DEFAULT_PASSWORD)
        op.bulk_insert(
            sa.table(
                "users",
                sa.column("id"),
                sa.column("organization_id"),
                sa.column("email"),
                sa.column("password_hash"),
                sa.column("full_name"),
                sa.column("is_active"),
                sa.column("created_at"),
                sa.column("updated_at"),
            ),
            [
                {
                    "id": _SUPER_ADMIN_ID,
                    "organization_id": None,
                    "email": _SUPER_ADMIN_EMAIL,
                    "password_hash": password_hash,
                    "full_name": "Super Administrator",
                    "is_active": True,
                    "created_at": now,
                    "updated_at": now,
                }
            ],
        )

        # Assign SUPER_ADMIN role to the user
        op.bulk_insert(
            sa.table(
                "user_roles",
                sa.column("user_id"),
                sa.column("role_id"),
                sa.column("organization_id"),
            ),
            [{"user_id": _SUPER_ADMIN_ID, "role_id": _SUPER_ADMIN_ROLE, "organization_id": None}],
        )


def downgrade() -> None:
    conn = op.get_bind()

    # Remove seeded user_roles and user
    conn.execute(sa.text("DELETE FROM user_roles WHERE user_id = :uid"), {"uid": _SUPER_ADMIN_ID})
    conn.execute(sa.text("DELETE FROM users WHERE id = :uid"), {"uid": _SUPER_ADMIN_ID})

    # Remove role_permissions
    for rp in ROLE_PERMISSIONS:
        conn.execute(
            sa.text("DELETE FROM role_permissions WHERE role_id = :rid AND permission_id = :pid"),
            {"rid": rp["role_id"], "pid": rp["permission_id"]},
        )

    # Remove permissions
    for p in PERMISSIONS:
        conn.execute(sa.text("DELETE FROM permissions WHERE id = :id"), {"id": p["id"]})

    # Remove roles
    for r in ROLES:
        conn.execute(sa.text("DELETE FROM roles WHERE id = :id"), {"id": r["id"]})

    # Remove plans
    for plan in PLANS:
        conn.execute(sa.text("DELETE FROM subscription_plans WHERE id = :id"), {"id": plan["id"]})
