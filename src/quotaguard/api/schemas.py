"""Pydantic v2 request/response schemas for all API endpoints."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Organization Schemas
# ---------------------------------------------------------------------------
class OrganizationCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    slug: str = Field(..., min_length=2, max_length=100, pattern=r"^[a-z0-9\-]+$")
    plan_tier: str = Field(default="FREE")


class OrganizationResponse(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    status: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class OrganizationListResponse(BaseModel):
    items: list[OrganizationResponse]
    total: int


# ---------------------------------------------------------------------------
# Plan Update Schema
# ---------------------------------------------------------------------------
class PlanChangeRequest(BaseModel):
    plan_tier: str = Field(..., description="Target plan tier: FREE, STARTER, PRO, ENTERPRISE")


# ---------------------------------------------------------------------------
# API Key Schemas
# ---------------------------------------------------------------------------
class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    expires_in_days: int | None = Field(None, ge=1, le=3650)


class ApiKeyCreateResponse(BaseModel):
    """Returned once upon creation. Plaintext key is NEVER stored."""

    id: uuid.UUID
    key_id: str
    prefix: str
    name: str
    status: str
    plaintext_key: str = Field(
        description="Full API key shown ONCE. Store it securely — it cannot be retrieved again."
    )
    expires_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ApiKeyResponse(BaseModel):
    """Safe view of an API key (plaintext secret is never returned after creation)."""

    id: uuid.UUID
    key_id: str
    prefix: str
    name: str
    status: str
    expires_at: datetime | None
    overlap_until: datetime | None
    created_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None

    model_config = {"from_attributes": True}


class ApiKeyRotateRequest(BaseModel):
    grace_period_seconds: int = Field(
        default=86400, ge=300, le=604800, description="Overlap window for old key (seconds)."
    )


# ---------------------------------------------------------------------------
# Usage Schemas
# ---------------------------------------------------------------------------
class UsageSummaryResponse(BaseModel):
    organization_id: str
    period: str
    total_requests: int
    successful_requests: int
    rate_limited_requests: int
    monthly_quota: int
    remaining_quota: int


# ---------------------------------------------------------------------------
# Quote Schema
# ---------------------------------------------------------------------------
class QuoteResponse(BaseModel):
    id: str
    author: str
    quote: str
    category: str


# ---------------------------------------------------------------------------
# Audit Log Schemas
# ---------------------------------------------------------------------------
class AuditLogEntry(BaseModel):
    id: uuid.UUID
    actor_id: uuid.UUID | None
    actor_type: str
    action: str
    resource_type: str
    resource_id: str
    ip_address: str | None
    before_state: dict[str, Any] | None
    after_state: dict[str, Any] | None
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogListResponse(BaseModel):
    items: list[AuditLogEntry]
    total: int


# ---------------------------------------------------------------------------
# Auth Schemas
# ---------------------------------------------------------------------------
class AdminLoginRequest(BaseModel):
    email: str
    password: str


class AdminLoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


# ---------------------------------------------------------------------------
# Health Check
# ---------------------------------------------------------------------------
class HealthResponse(BaseModel):
    status: str
    version: str
    timestamp: datetime


class ReadinessResponse(BaseModel):
    status: str
    database: bool
    redis: bool


# ---------------------------------------------------------------------------
# Error Response (RFC 7807 Problem Details)
# ---------------------------------------------------------------------------
class ProblemDetail(BaseModel):
    type: str = "about:blank"
    title: str
    status: int
    detail: str
    instance: str | None = None
