"""Admin router: Organizations, API Keys, Usage, Audit Logs, and Plans."""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Path, status

from quotaguard.api.dependencies import (
    AppSettings,
    DBSession,
    require_permission,
)
from quotaguard.api.schemas import (
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApiKeyResponse,
    ApiKeyRotateRequest,
    AuditLogEntry,
    AuditLogListResponse,
    OrganizationCreateRequest,
    OrganizationListResponse,
    OrganizationResponse,
    PlanChangeRequest,
    UsageSummaryResponse,
)
from quotaguard.core.exceptions import ConflictError, NotFoundError
from quotaguard.domain.enums import PermissionCode, PlanTier
from quotaguard.repositories.postgres import (
    PostgresApiKeyRepository,
    PostgresAuditLogRepository,
    PostgresOrganizationRepository,
    PostgresPlanRepository,
    PostgresSubscriptionRepository,
    PostgresUsageRepository,
)
from quotaguard.services.auth_service import AdminPrincipal
from quotaguard.services.key_service import KeyService
from quotaguard.services.plan_service import PlanService
from quotaguard.services.rbac_service import RbacService

router = APIRouter(prefix="/admin", tags=["Administration"])


# ---------------------------------------------------------------------------
# Admin User Authentication
# ---------------------------------------------------------------------------
@router.post(
    "/auth/login",
    summary="Admin Login",
    description="Authenticate an admin user and receive a JWT access token.",
)
async def admin_login(
    email: Annotated[str, Body(embed=True)],
    password: Annotated[str, Body(embed=True)],
    db: DBSession,
    settings: AppSettings,
) -> dict[str, Any]:
    from quotaguard.core.security import create_jwt_token, verify_password
    from quotaguard.repositories.postgres import PostgresUserRepository

    user_repo = PostgresUserRepository(db)
    user = await user_repo.get_by_email(email)
    if user is None or not verify_password(password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been deactivated.",
        )

    roles = [r.name for r in user.roles]
    org_id = str(user.organization_id) if user.organization_id else None
    secret = settings.jwt_secret_key.get_secret_value()
    token = create_jwt_token(
        data={"sub": str(user.id), "email": user.email, "roles": roles, "organization_id": org_id},
        secret_key=secret,
    )
    return {"access_token": token, "token_type": "bearer"}


# ---------------------------------------------------------------------------
# Organization Management
# ---------------------------------------------------------------------------
@router.post(
    "/organizations",
    response_model=OrganizationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create organization",
)
async def create_organization(
    payload: OrganizationCreateRequest,
    db: DBSession,
    principal: AdminPrincipal = require_permission(PermissionCode.ORGANIZATIONS_CREATE),
) -> OrganizationResponse:
    org_repo = PostgresOrganizationRepository(db)
    plan_repo = PostgresPlanRepository(db)
    sub_repo = PostgresSubscriptionRepository(db)
    audit_repo = PostgresAuditLogRepository(db)

    svc = PlanService(org_repo, plan_repo, sub_repo, audit_repo)
    try:
        tier = PlanTier(payload.plan_tier.upper())
    except ValueError as err:
        raise HTTPException(
            status_code=422, detail=f"Unknown plan tier: {payload.plan_tier}"
        ) from err
    try:
        org, _ = await svc.create_organization(
            name=payload.name,
            slug=payload.slug,
            actor_id=principal.user_id,
            plan_tier=tier,
        )
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=exc.message) from exc
    return OrganizationResponse.model_validate(org)


@router.get(
    "/organizations",
    response_model=OrganizationListResponse,
    summary="List all organizations",
)
async def list_organizations(
    db: DBSession,
    principal: AdminPrincipal = require_permission(PermissionCode.ORGANIZATIONS_READ),
) -> OrganizationListResponse:
    org_repo = PostgresOrganizationRepository(db)
    is_platform = RbacService.is_platform_role(principal.roles)
    if is_platform:
        orgs = await org_repo.list_all()
    else:
        # Tenant-scoped: return only own organization
        if principal.organization_id:
            org = await org_repo.get_by_id(principal.organization_id)
            orgs = [org] if org else []
        else:
            orgs = []
    return OrganizationListResponse(
        items=[OrganizationResponse.model_validate(o) for o in orgs],
        total=len(orgs),
    )


@router.get(
    "/organizations/{organization_id}",
    response_model=OrganizationResponse,
    summary="Get organization by ID",
)
async def get_organization(
    organization_id: Annotated[uuid.UUID, Path()],
    db: DBSession,
    principal: AdminPrincipal = require_permission(PermissionCode.ORGANIZATIONS_READ),
) -> OrganizationResponse:
    # Tenant isolation: non-platform users can only read their own org
    is_platform = RbacService.is_platform_role(principal.roles)
    if not is_platform and principal.organization_id != organization_id:
        raise HTTPException(status_code=403, detail="Access denied to this organization.")

    org_repo = PostgresOrganizationRepository(db)
    org = await org_repo.get_by_id(organization_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    return OrganizationResponse.model_validate(org)


@router.patch(
    "/organizations/{organization_id}/plan",
    response_model=OrganizationResponse,
    summary="Change organization subscription plan",
)
async def change_org_plan(
    organization_id: Annotated[uuid.UUID, Path()],
    payload: PlanChangeRequest,
    db: DBSession,
    principal: AdminPrincipal = require_permission(PermissionCode.PLANS_UPDATE),
) -> OrganizationResponse:
    is_platform = RbacService.is_platform_role(principal.roles)
    if not is_platform and principal.organization_id != organization_id:
        raise HTTPException(status_code=403, detail="Access denied.")

    org_repo = PostgresOrganizationRepository(db)
    plan_repo = PostgresPlanRepository(db)
    sub_repo = PostgresSubscriptionRepository(db)
    audit_repo = PostgresAuditLogRepository(db)
    svc = PlanService(org_repo, plan_repo, sub_repo, audit_repo)

    try:
        tier = PlanTier(payload.plan_tier.upper())
    except ValueError as err:
        raise HTTPException(
            status_code=422, detail=f"Unknown plan tier: {payload.plan_tier}"
        ) from err

    try:
        await svc.change_plan(organization_id, tier, principal.user_id)
    except NotFoundError as exc:
        raise HTTPException(status_code=404, detail=exc.message) from exc

    org = await org_repo.get_by_id(organization_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    return OrganizationResponse.model_validate(org)


@router.post(
    "/organizations/{organization_id}/suspend",
    response_model=OrganizationResponse,
    summary="Suspend an organization",
)
async def suspend_organization(
    organization_id: Annotated[uuid.UUID, Path()],
    db: DBSession,
    principal: AdminPrincipal = require_permission(PermissionCode.ORGANIZATIONS_SUSPEND),
) -> OrganizationResponse:
    org_repo = PostgresOrganizationRepository(db)
    plan_repo = PostgresPlanRepository(db)
    sub_repo = PostgresSubscriptionRepository(db)
    audit_repo = PostgresAuditLogRepository(db)
    svc = PlanService(org_repo, plan_repo, sub_repo, audit_repo)
    result = await svc.suspend_organization(organization_id, principal.user_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    return OrganizationResponse.model_validate(result)


# ---------------------------------------------------------------------------
# API Key Management
# ---------------------------------------------------------------------------
@router.post(
    "/organizations/{organization_id}/keys",
    response_model=ApiKeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create an API key for an organization",
)
async def create_api_key(
    organization_id: Annotated[uuid.UUID, Path()],
    payload: ApiKeyCreateRequest,
    db: DBSession,
    settings: AppSettings,
    principal: AdminPrincipal = require_permission(PermissionCode.API_KEYS_CREATE),
) -> ApiKeyCreateResponse:
    is_platform = RbacService.is_platform_role(principal.roles)
    if not is_platform and principal.organization_id != organization_id:
        raise HTTPException(status_code=403, detail="Access denied.")

    key_repo = PostgresApiKeyRepository(db)
    audit_repo = PostgresAuditLogRepository(db)
    svc = KeyService(key_repo, audit_repo, settings)

    result = await svc.create_key(
        organization_id=organization_id,
        name=payload.name,
        actor_id=principal.user_id,
        expires_in_days=payload.expires_in_days,
    )
    return ApiKeyCreateResponse(
        id=result.api_key.id,
        key_id=result.api_key.key_id,
        prefix=result.api_key.prefix,
        name=result.api_key.name,
        status=result.api_key.status,
        plaintext_key=result.plaintext_key,
        expires_at=result.api_key.expires_at,
        created_at=result.api_key.created_at,
    )


@router.get(
    "/organizations/{organization_id}/keys",
    response_model=list[ApiKeyResponse],
    summary="List API keys for an organization",
)
async def list_api_keys(
    organization_id: Annotated[uuid.UUID, Path()],
    db: DBSession,
    include_revoked: bool = False,
    principal: AdminPrincipal = require_permission(PermissionCode.API_KEYS_READ),
) -> list[ApiKeyResponse]:
    is_platform = RbacService.is_platform_role(principal.roles)
    if not is_platform and principal.organization_id != organization_id:
        raise HTTPException(status_code=403, detail="Access denied.")

    key_repo = PostgresApiKeyRepository(db)
    keys = await key_repo.list_by_org(organization_id, include_revoked=include_revoked)
    return [ApiKeyResponse.model_validate(k) for k in keys]


@router.post(
    "/keys/{key_id}/rotate",
    response_model=ApiKeyCreateResponse,
    summary="Rotate an API key (zero-downtime)",
)
async def rotate_api_key(
    key_id: Annotated[uuid.UUID, Path()],
    payload: ApiKeyRotateRequest,
    db: DBSession,
    settings: AppSettings,
    principal: AdminPrincipal = require_permission(PermissionCode.API_KEYS_ROTATE),
) -> ApiKeyCreateResponse:
    key_repo = PostgresApiKeyRepository(db)
    audit_repo = PostgresAuditLogRepository(db)

    is_platform = RbacService.is_platform_role(principal.roles)
    if not is_platform:
        if principal.organization_id is None:
            raise HTTPException(status_code=403, detail="Organization context required.")
        target_key = await key_repo.get_by_id_and_org(key_id, principal.organization_id)
        if target_key is None:
            raise HTTPException(status_code=404, detail="API key not found.")
        org_id = target_key.organization_id
    else:
        from sqlalchemy import select

        from quotaguard.infrastructure.models import ApiKeyModel

        stmt = select(ApiKeyModel).where(ApiKeyModel.id == key_id)
        res = await db.execute(stmt)
        target_key = res.scalar_one_or_none()
        if target_key is None:
            raise HTTPException(status_code=404, detail="API key not found.")
        org_id = target_key.organization_id

    svc = KeyService(key_repo, audit_repo, settings)
    try:
        result = await svc.rotate_key(
            key_uuid=key_id,
            organization_id=org_id,
            actor_id=principal.user_id,
            grace_period_seconds=payload.grace_period_seconds,
        )
    except (NotFoundError, ConflictError) as exc:
        raise HTTPException(status_code=409, detail=exc.message) from exc

    return ApiKeyCreateResponse(
        id=result.api_key.id,
        key_id=result.api_key.key_id,
        prefix=result.api_key.prefix,
        name=result.api_key.name,
        status=result.api_key.status,
        plaintext_key=result.plaintext_key,
        expires_at=result.api_key.expires_at,
        created_at=result.api_key.created_at,
    )


@router.delete(
    "/keys/{key_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke an API key immediately",
)
async def revoke_api_key(
    key_id: Annotated[uuid.UUID, Path()],
    db: DBSession,
    settings: AppSettings,
    principal: AdminPrincipal = require_permission(PermissionCode.API_KEYS_REVOKE),
) -> None:
    key_repo = PostgresApiKeyRepository(db)
    audit_repo = PostgresAuditLogRepository(db)

    is_platform = RbacService.is_platform_role(principal.roles)
    if not is_platform:
        if principal.organization_id is None:
            raise HTTPException(status_code=403, detail="Organization context required.")
        target_key = await key_repo.get_by_id_and_org(key_id, principal.organization_id)
        if target_key is None:
            raise HTTPException(status_code=404, detail="API key not found.")
        org_id = target_key.organization_id
    else:
        from sqlalchemy import select

        from quotaguard.infrastructure.models import ApiKeyModel

        stmt = select(ApiKeyModel).where(ApiKeyModel.id == key_id)
        res = await db.execute(stmt)
        target_key = res.scalar_one_or_none()
        if target_key is None:
            raise HTTPException(status_code=404, detail="API key not found.")
        org_id = target_key.organization_id

    svc = KeyService(key_repo, audit_repo, settings)
    try:
        await svc.revoke_key(key_id, org_id, principal.user_id)
    except NotFoundError as exc:
        raise HTTPException(status_code=404, detail=exc.message) from exc
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=exc.message) from exc


# ---------------------------------------------------------------------------
# Usage Analytics
# ---------------------------------------------------------------------------
@router.get(
    "/usage",
    response_model=UsageSummaryResponse,
    summary="Platform-wide usage overview (operator only)",
)
async def get_platform_usage(
    organization_id: uuid.UUID,
    db: DBSession,
    period: str | None = None,
    principal: AdminPrincipal = require_permission(PermissionCode.USAGE_READ),
) -> UsageSummaryResponse:
    period_bucket = period or datetime.now(UTC).strftime("%Y-%m")
    usage_repo = PostgresUsageRepository(db)
    sub_repo = PostgresSubscriptionRepository(db)

    summary = await usage_repo.get_usage_summary(organization_id, period_bucket)
    sub = await sub_repo.get_by_org(organization_id)
    quota = sub.plan.monthly_quota if sub else 0
    used = summary.get("total_requests", 0)

    return UsageSummaryResponse(
        organization_id=str(organization_id),
        period=period_bucket,
        total_requests=used,
        successful_requests=summary.get("successful_requests", 0),
        rate_limited_requests=summary.get("rate_limited_requests", 0),
        monthly_quota=quota,
        remaining_quota=max(0, quota - used),
    )


# ---------------------------------------------------------------------------
# Audit Logs
# ---------------------------------------------------------------------------
@router.get(
    "/audit-logs",
    response_model=AuditLogListResponse,
    summary="Retrieve audit logs",
)
async def get_audit_logs(
    db: DBSession,
    organization_id: uuid.UUID | None = None,
    limit: int = 100,
    offset: int = 0,
    principal: AdminPrincipal = require_permission(PermissionCode.AUDIT_LOGS_READ),
) -> AuditLogListResponse:
    audit_repo = PostgresAuditLogRepository(db)

    is_platform = RbacService.is_platform_role(principal.roles)
    # Tenant users can only query their own org's logs
    effective_org_id = organization_id
    if not is_platform:
        effective_org_id = principal.organization_id

    logs = await audit_repo.list_by_org(effective_org_id, limit=limit, offset=offset)
    items = [
        AuditLogEntry(
            id=log.id,
            actor_id=log.actor_id,
            actor_type=log.actor_type,
            action=log.action,
            resource_type=log.resource_type,
            resource_id=log.resource_id,
            ip_address=log.ip_address,
            before_state=log.before_state,
            after_state=log.after_state,
            created_at=log.created_at,
        )
        for log in logs
    ]
    return AuditLogListResponse(items=items, total=len(items))
