# QuotaGuard — Database Architecture & Schema Specification

**Document Version:** 1.0.0  
**Target Engine:** PostgreSQL 15+  
**Design Paradigm:** Third Normal Form (3NF) with targeted read-aggregates for analytical performance  
**Timestamp Standard:** UTC timestamps with timezone (`TIMESTAMP WITH TIME ZONE`)  
**Identifier Standard:** UUIDv7 (Monotonically increasing time-ordered UUIDs to prevent B-tree fragmentation)

---

## 1. Schema Overview & Relational Model

```mermaid
erDiagram
    organizations ||--o{ users : "has"
    organizations ||--o{ api_keys : "owns"
    organizations ||--o{ subscriptions : "holds"
    organizations ||--o{ usage_events : "incurs"
    organizations ||--o{ usage_aggregates : "summarizes"
    organizations ||--o{ audit_logs : "records"
    organizations ||--o{ idempotency_records : "tracks"

    subscription_plans ||--o{ subscriptions : "defines"
    users ||--o{ user_roles : "assigned"
    roles ||--o{ user_roles : "defines"
    roles ||--o{ role_permissions : "includes"
    permissions ||--o{ role_permissions : "grants"
    api_keys ||--o{ usage_events : "generates"
```

---

## 2. DDL Schema Definition (PostgreSQL 15)

```sql
-- Enable necessary extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================================
-- 1. Organizations & Tenants
-- ============================================================================
CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(100) NOT NULL UNIQUE,
    status VARCHAR(50) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    
    CONSTRAINT chk_org_status CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED'))
);

CREATE INDEX idx_organizations_status ON organizations(status);

-- ============================================================================
-- 2. RBAC & Identity (Users, Roles, Permissions)
-- ============================================================================
CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(50) NOT NULL UNIQUE,
    description TEXT,
    is_system_role BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC')
);

CREATE TABLE permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code VARCHAR(100) NOT NULL UNIQUE,
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC')
);

CREATE TABLE role_permissions (
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC')
);

CREATE INDEX idx_users_org_id ON users(organization_id);

CREATE TABLE user_roles (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX idx_user_roles_user ON user_roles(user_id);
CREATE INDEX idx_user_roles_org ON user_roles(organization_id);

-- ============================================================================
-- 3. Subscription & Plan Management
-- ============================================================================
CREATE TABLE subscription_plans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tier VARCHAR(50) NOT NULL UNIQUE,
    name VARCHAR(100) NOT NULL,
    rps_limit INT NOT NULL,
    rpm_limit INT NOT NULL,
    monthly_quota BIGINT NOT NULL,
    burst_capacity INT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    
    CONSTRAINT chk_plan_limits CHECK (
        rps_limit > 0 AND rpm_limit > 0 AND monthly_quota >= 0 AND burst_capacity >= 0
    )
);

CREATE TABLE subscriptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT UNIQUE,
    plan_id UUID NOT NULL REFERENCES subscription_plans(id) ON DELETE RESTRICT,
    status VARCHAR(50) NOT NULL DEFAULT 'ACTIVE',
    current_period_start TIMESTAMP WITH TIME ZONE NOT NULL,
    current_period_end TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    
    CONSTRAINT chk_sub_status CHECK (status IN ('ACTIVE', 'CANCELED', 'PAST_DUE')),
    CONSTRAINT chk_sub_period CHECK (current_period_end > current_period_start)
);

CREATE INDEX idx_subscriptions_org_plan ON subscriptions(organization_id, plan_id);

-- ============================================================================
-- 4. API Keys & Lifecycle Management
-- ============================================================================
CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    key_id VARCHAR(32) NOT NULL UNIQUE,
    prefix VARCHAR(20) NOT NULL,
    secret_hash VARCHAR(64) NOT NULL,
    name VARCHAR(100) NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'ACTIVE',
    expires_at TIMESTAMP WITH TIME ZONE,
    overlap_until TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    revoked_at TIMESTAMP WITH TIME ZONE,
    last_used_at TIMESTAMP WITH TIME ZONE,

    CONSTRAINT chk_key_status CHECK (status IN ('ACTIVE', 'ROTATING', 'REVOKED', 'EXPIRED')),
    CONSTRAINT chk_key_rotation CHECK (
        (status = 'ROTATING' AND overlap_until IS NOT NULL) OR
        (status <> 'ROTATING')
    )
);

-- Fast B-Tree index for O(1) key identification on incoming API requests
CREATE UNIQUE INDEX idx_api_keys_lookup ON api_keys(key_id);

-- Partial index for active and rotating keys within tenant scope
CREATE INDEX idx_api_keys_org_active ON api_keys(organization_id, status)
WHERE status IN ('ACTIVE', 'ROTATING');

-- ============================================================================
-- 5. Usage Metering & Accounting
-- ============================================================================
CREATE TABLE usage_events (
    event_id UUID PRIMARY KEY, -- Monotonically increasing UUIDv7 from gateway
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    api_key_id UUID NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
    endpoint VARCHAR(255) NOT NULL,
    method VARCHAR(10) NOT NULL,
    status_code INT NOT NULL,
    response_time_ms INT NOT NULL,
    client_ip VARCHAR(45),
    idempotency_key VARCHAR(255),
    recorded_at TIMESTAMP WITH TIME ZONE NOT NULL
);

-- Clustered / Time-ordered indexing for historical range queries
CREATE INDEX idx_usage_events_org_time ON usage_events(organization_id, recorded_at DESC);
CREATE INDEX idx_usage_events_key_time ON usage_events(api_key_id, recorded_at DESC);

-- Pre-aggregated monthly ledger for sub-millisecond usage balance reads
CREATE TABLE usage_aggregates (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    period_bucket VARCHAR(7) NOT NULL, -- e.g., '2026-11'
    total_requests BIGINT NOT NULL DEFAULT 0,
    successful_requests BIGINT NOT NULL DEFAULT 0,
    rate_limited_requests BIGINT NOT NULL DEFAULT 0,
    last_updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    
    PRIMARY KEY (organization_id, period_bucket),
    CONSTRAINT chk_aggregates_non_negative CHECK (
        total_requests >= 0 AND successful_requests >= 0 AND rate_limited_requests >= 0
    )
);

-- ============================================================================
-- 6. Audit Logging & Compliance
-- ============================================================================
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL,
    actor_id UUID,
    actor_type VARCHAR(50) NOT NULL, -- 'USER', 'API_KEY', 'SYSTEM'
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(50) NOT NULL,
    resource_id VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45),
    user_agent VARCHAR(255),
    before_state JSONB,
    after_state JSONB,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC')
);

CREATE INDEX idx_audit_logs_org_time ON audit_logs(organization_id, created_at DESC);
CREATE INDEX idx_audit_logs_action ON audit_logs(action);

-- ============================================================================
-- 7. Distributed Idempotency Records
-- ============================================================================
CREATE TABLE idempotency_records (
    key VARCHAR(255) PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    response_status INT NOT NULL,
    response_body JSONB NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_idempotency_expires ON idempotency_records(expires_at);

-- ============================================================================
-- 8. Transactional Outbox (Durable Event Dispatcher)
-- ============================================================================
CREATE TABLE outbox_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type VARCHAR(100) NOT NULL,
    payload JSONB NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'PENDING',
    retry_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    processed_at TIMESTAMP WITH TIME ZONE,
    
    CONSTRAINT chk_outbox_status CHECK (status IN ('PENDING', 'PUBLISHED', 'FAILED'))
);

CREATE INDEX idx_outbox_pending ON outbox_events(status, created_at)
WHERE status = 'PENDING';
```

---

## 3. Indexing Strategy & Performance Rationale

1. **`idx_api_keys_lookup` (Unique B-tree on `key_id`)**:
   - The incoming request passes `X-API-Key: qg_live_<key_id>_<secret>`.
   - The gateway parses `key_id` and performs a point lookup `WHERE key_id = :key_id`.
   - B-tree depth is $\le 3$, producing a search time of $< 0.1\text{ms}$.
2. **`idx_api_keys_org_active` (Partial Index)**:
   - When listing or validating active keys for an organization, revoked or expired keys are filtered out at the index level, dramatically reducing index page size in memory.
3. **`idx_usage_events_org_time` (Composite B-tree)**:
   - Analytical queries for billing (e.g. `WHERE organization_id = :org_id AND recorded_at BETWEEN :start AND :end`) utilize this composite index for index-range scans without table-wide sequential scans.
4. **UUIDv7 for High-Insert Tables**:
   - Random UUIDv4 causes index leaf page fragmentation because incoming keys are scattered randomly across the B-tree.
   - UUIDv7 embeds a 48-bit millisecond timestamp in the high bits, ensuring new rows append cleanly to the right side of the B-tree, preserving cache locality and write performance.

---

## 4. Multi-Tenant Query Isolation Patterns

To enforce tenant ownership at the data-access layer:

```python
# Repository pattern enforcement:
class SQLAlchemyApiKeyRepository:
    async def get_by_key_id_and_org(
        self, session: AsyncSession, key_id: str, organization_id: uuid.UUID
    ) -> Optional[ApiKey]:
        # Enforces BOTH key_id AND organization_id
        stmt = (
            select(ApiKey)
            .where(
                ApiKey.key_id == key_id,
                ApiKey.organization_id == organization_id,
            )
        )
        result = await session.execute(stmt)
        return result.scalar_one_or_none()
```

Every database query in the service layer requires an authenticated `organization_id` context parameter, ensuring cross-tenant queries cannot execute even if a client crafts a query containing foreign resource IDs.
