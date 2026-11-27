# QuotaGuard — System Design Document (DESIGN.md)

**Document Version:** 1.0.0  
**Status:** DRAFT (Pending Architecture Approval — Milestone 1)  
**Author:** Principal Backend Architect & Systems Engineer  
**Date:** 2026-11-20  

---

## 1. Executive Summary & Vision

**QuotaGuard** is an enterprise-grade API Access, Rate Limiting, and Monetization Gateway. It acts as a reverse proxy/enforcement layer in front of protected upstream services (specifically the `/v1/quote` endpoint in this reference deployment), ensuring strict tenant isolation, cryptographic API key authentication, fine-grained Role-Based Access Control (RBAC), multi-tier distributed rate limiting, and financial-grade usage metering.

The system is designed to sustain over **200 requests per second (RPS)** per node with a **p95 rate-limiter latency overhead under 10ms**, capable of scaling horizontally behind a load balancer with zero-loss request accounting and resilient fail-closed security properties.

---

## 2. Requirements Analysis

### 2.1 Functional Requirements
1. **Multi-Tenant Organization Management**:
   - Create, read, update, suspend, and reactivate organizations.
   - Strict tenant boundary: Organization A can never observe or mutate Organization B's resources.
2. **Subscription & Plan Engine**:
   - Predefined tiers (`FREE`, `STARTER`, `PRO`, `ENTERPRISE`) with configurable Rate Limits (RPS, RPM) and monthly Quotas.
   - Support for mid-cycle plan upgrades and downgrades with deterministic quota adjustments.
3. **API Key Security & Lifecycle**:
   - Cryptographically secure 256-bit entropy keys with structured public prefixes (`qg_live_<key_id>_<secret>`).
   - Plaintext exposed strictly once at generation time.
   - Keyed HMAC-SHA256 digests stored in database using an out-of-band secret pepper.
   - Zero-downtime key rotation: `ACTIVE` → `ROTATING` (dual-key overlap grace period) → `REVOKED`/`EXPIRED`.
   - Emergency revocation capability with sub-second cache invalidation.
4. **Distributed Rate Limiting & Quotas**:
   - Enforce limits per API key, per organization, and per plan.
   - Distributed atomic evaluation across multiple FastAPI instances via Redis.
   - Deterministic HTTP 429 responses with standard IETF headers (`RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, `Retry-After`).
5. **Accurate Usage Metering**:
   - Every successfully served `/v1/quote` request produces exactly one durable usage record.
   - Clear lifecycle distinction: `Received` → `Authenticated` → `Rate-Limited` → `Served` → `Metered`.
   - At-least-once message delivery combined with idempotent consumer processing ensuring exactly-once accounting semantics.
6. **Administrative & RBAC Operations**:
   - Granular RBAC with 6 core roles: `SUPER_ADMIN`, `PLATFORM_OPERATOR`, `ORGANIZATION_OWNER`, `ORGANIZATION_ADMIN`, `DEVELOPER`, `READ_ONLY_AUDITOR`.
   - Explicit permissions (e.g., `organizations:create`, `api_keys:rotate`, `usage:read`).
   - Audit logging for all mutating administrative operations.

### 2.2 Non-Functional Requirements
- **Performance**: Throughput ≥ 200 RPS; rate-limiter Redis roundtrip p95 < 10ms; quote proxy p95 < 25ms.
- **Security**: Zero plaintext key storage, constant-time hash comparisons, secure pepper isolation, strict fail-closed auth.
- **Reliability & Consistency**: Multi-node consistency; fail-closed on auth errors; resilient queueing for metering events; crash-safe recovery.
- **Observability**: Structured JSON logging (correlation/request ID propagation), health/readiness endpoints (`/health`, `/ready`).
- **Code Quality**: Python 3.11, strict typing (`mypy --strict`), Ruff linting/formatting, no wildcard suppressions, Clean Architecture.

---

## 3. Ambiguities & Open Architectural Questions

The following ambiguities were identified in the project specification and require architectural consensus:

| # | Ambiguity / Question | Options Considered | Recommended Decision & Default Assumption |
|---|---|---|---|
| **Q1** | **Admin Authentication Mechanism**<br>How do administrative users authenticate against `/admin/*`? | **A:** Static admin API keys.<br>**B:** JWT tokens (OAuth2/Bearer) issued via an `/auth/login` endpoint.<br>**C:** Mutual TLS. | **Option B (JWT with RBAC claims)**: Production commercial SaaS platforms decouple administrative identity (human/IAM users) from machine API keys. We implement JWT-based Bearer auth for `/admin/*` and API Key auth for `/v1/*`. |
| **Q2** | **Mid-Month Plan Change Policy**<br>When an organization changes plan mid-month, how are quotas calculated? | **A:** Reset usage to 0.<br>**B:** Retain current monthly usage counter against the new plan limit.<br>**C:** Pro-rate quota based on days remaining. | **Option B (Usage Retention)**: Retain current monthly usage. If Org consumed 8,000 requests on FREE (10,000 cap) and upgrades to STARTER (100,000 cap), remaining quota is immediately 92,000. If downgrading below current usage, immediate 429 until next month. This prevents abuse cycles (upgrading/downgrading to reset quotas). |
| **Q3** | **API Key Structure & Lookup Index**<br>How to look up HMAC-hashed keys efficiently without table scans? | **A:** Hash the entire raw key with HMAC and index `key_hash`.<br>**B:** Structured key `qg_live_<key_id>_<secret>` where `key_id` is public lookup key, and `secret` is hashed.<br>**C:** Plain key with unkeyed SHA-256 lookup index and keyed HMAC verification. | **Option B (Structured Key with Prefix/ID)**: Stripe-like format: `qg_live_<uuid8>_<random_256bit_hex>`. Lookup `key_id` in database/cache in O(1), then perform constant-time `hmac.compare_digest(stored_hmac, compute_hmac(pepper, secret))`. Enables fast indexing, immediate revocation, and clear key identification. |
| **Q4** | **Rate Limiter Failure Mode (Fail-Open vs Fail-Closed)**<br>What happens if Redis becomes completely unavailable during `/v1/quote`? | **A:** Fail-open (allow requests without rate checks).<br>**B:** Fail-closed (return HTTP 503 / 500).<br>**C:** Degraded local in-memory fallback limit. | **Option B (Fail-Closed by default for Quotas, Configurable for RPS)**: In a monetization gateway, failing open allows unlimited quota bypass (financial loss). We implement fail-closed for authentication and monthly quotas, returning HTTP 503 `Service Unavailable`. |
| **Q5** | **Metering Architecture vs Gateway Latency**<br>Should request metering write directly to PostgreSQL or buffer through an event stream? | **A:** Synchronous DB write on every request.<br>**B:** Redis Streams + Asynchronous Background Worker with Transactional Outbox & Idempotency.<br>**C:** In-memory batching inside FastAPI process. | **Option B (Redis Streams + Outbox Worker)**: Synchronous DB writes at 200+ RPS introduce connection pool exhaustion and 20-50ms latency spikes. Redis Streams provides durable, ordered buffering with consumer groups and zero gateway latency impact. |

---

## 4. Proposed High-Level Architecture

### 4.1 System Context Diagram

```mermaid
flowchart TD
    Client[API Consumer / Client] -->|GET /v1/quote (API Key)| LB[Reverse Proxy / Load Balancer]
    Admin[Admin / Operator] -->|POST /admin/* (JWT)| LB

    LB --> App1[FastAPI Gateway Node 1]
    LB --> App2[FastAPI Gateway Node 2]
    LB --> AppN[FastAPI Gateway Node N]

    subgraph Caching & Rate Limiting [Redis Cluster / Sentinel]
        RedisAuth[(Key & Auth Cache)]
        RedisLimiter[(Rate Limiter State GCRA/Lua)]
        RedisStream[(Metering Event Stream)]
    end

    subgraph Persistent Storage [PostgreSQL 15]
        PG_Master[(Primary Database)]
        PG_Outbox[(Outbox & Metering)]
        PG_Audit[(Audit Logs)]
    end

    App1 <--> RedisAuth
    App1 <--> RedisLimiter
    App1 -->|XADD usage_events| RedisStream
    App1 <--> PG_Master

    App2 <--> RedisAuth
    App2 <--> RedisLimiter
    App2 -->|XADD usage_events| RedisStream
    App2 <--> PG_Master

    Worker[Metering Background Worker] -->|XREADGROUP| RedisStream
    Worker -->|Batch Idempotent Upsert| PG_Outbox
    Worker -->|XACK| RedisStream

    ReconJob[Reconciliation & Quota Sync Job] --> PG_Master
    ReconJob --> RedisLimiter
```

---

## 5. Clean Architecture & Layering

The codebase enforces strict separation of concerns, avoiding leaky abstractions:

```
src/quotaguard/
├── api/                     # Interface Layer (FastAPI routes, schemas, dependencies)
│   ├── v1/                  # Public API (/v1/quote)
│   ├── admin/               # Administrative API (/admin/*)
│   ├── middleware/          # Security, Request ID, Logging, Error handling
│   └── dependencies.py      # Auth, RBAC, DB session, Redis injection
├── core/                    # Core Config & Cross-Cutting
│   ├── config.py            # Pydantic Settings (env validation)
│   ├── security.py          # Cryptography (HMAC, hashing, token issuance)
│   ├── exceptions.py        # Domain & Infrastructure exceptions
│   └── logging.py           # Structured JSON logger
├── domain/                  # Enterprise Business Rules (Entities, Value Objects, Enums)
│   ├── models/              # Pure domain models (Org, Key, Plan, Quota)
│   ├── enums.py             # Roles, Permissions, KeyStatus, PlanTier
│   └── events.py            # Domain events (KeyRotated, UsageRecorded)
├── services/                # Application Business Logic (Use Cases)
│   ├── auth_service.py      # API key verification, Admin authentication
│   ├── key_service.py       # Generation, safe rotation, revocation
│   ├── rbac_service.py      # Policy evaluation & authorization
│   ├── plan_service.py      # Organization plan assignments & upgrades
│   └── audit_service.py     # Recording administrative actions
├── engine/                  # Specialized High-Performance Engines
│   ├── rate_limiter/        # Distributed GCRA / Token Bucket engine & Lua scripts
│   └── metering/            # Event emission, aggregation & buffer abstraction
├── repositories/            # Data Access Interfaces & SQLAlchemy Implementations
│   ├── interfaces/          # Abstract Base Classes (Repository pattern)
│   └── postgres/            # SQLAlchemy 2.0 async repository implementations
├── infrastructure/          # External Systems Integration
│   ├── database.py          # PostgreSQL async engine & sessionmaker
│   ├── redis.py             # Redis connection pool & client factory
│   └── quotes_provider.py   # Upstream quotes catalog provider
└── workers/                 # Background Processing
    ├── metering_worker.py   # Redis Stream consumer & idempotent DB persister
    └── reconciliation.py    # Drift detection between Redis counters and PG aggregates
```

---

## 6. Detailed Technical Deep-Dives

### 6.1 API Key Security & Lifecycle Architecture

#### Structure of the API Key:
```
qg_live_<key_id>_<secret>
│   │     │        └─ 256 bits of CSPRNG entropy (hex / base62, ~43 characters)
│   │     └────────── 12-character public identifier for O(1) DB/cache lookup
│   └──────────────── Environment tag (live / test)
└──────────────────── Brand prefix (QuotaGuard)
```

#### Cryptographic Storage Model:
- **Never store the secret in plaintext.**
- A secret system-wide **Pepper** is stored in environment variables / KMS outside the database.
- Database stores:
  - `key_id`: unique indexed string.
  - `secret_hash`: `HMAC-SHA256(pepper, secret)`.
  - `prefix`: visible hint (e.g. `qg_live_a1b2...`).
  - `organization_id`: tenant ownership.
  - `status`: `ACTIVE`, `ROTATING`, `REVOKED`, `EXPIRED`.
  - `expires_at`: UTC timestamp.
  - `overlap_until`: UTC timestamp for rotation grace period.
- **Verification Flow**:
  1. Extract `key_id` and `secret` from incoming `X-API-Key`.
  2. Query Redis cache for `key_id`. If miss, query PostgreSQL.
  3. Compute `expected_hash = HMAC-SHA256(pepper, secret)`.
  4. Perform constant-time comparison `secrets.compare_digest(stored_hash, expected_hash)`.
  5. Check `status` and timestamps. If status is `ROTATING`, accept if `now() < overlap_until`.

#### Zero-Downtime Rotation State Machine:
```mermaid
stateDiagram-v2
    [*] --> ACTIVE: Key Created (Plaintext shown once)
    ACTIVE --> ROTATING: Trigger Rotation (POST /admin/keys/{id}/rotate)
    note right of ROTATING
      - Old key marked ROTATING with overlap_until = now() + grace_period
      - New key generated and marked ACTIVE
      - Both keys valid for requests
    end note
    ROTATING --> EXPIRED: overlap_until elapsed
    ACTIVE --> REVOKED: Explicit Revocation (DELETE /admin/keys/{id})
    ROTATING --> REVOKED: Emergency Revocation
    EXPIRED --> [*]
    REVOKED --> [*]
```

---

### 6.2 Distributed Rate-Limiting Engine: Algorithm Comparison & Selection

We evaluated four standard rate limiting algorithms:

| Algorithm | Multi-Instance Consistency | Memory per Tenant/Key | Precision & Burst Handling | Algorithmic Complexity in Redis | Decision |
|---|---|---|---|---|---|
| **Fixed Window** | High (Atomic INCR) | Very Low (1 key per window) | **Poor**: Boundary burst allows 2x limit at window edge | O(1) | **Rejected** (Violates burst criteria) |
| **Sliding Window Log** | High (Redis ZSET) | **High**: O(N) where N = request count in window | **High**: Exact precision | O(log N) + ZREMRANGEBYSCORE | **Rejected** (Unacceptable memory at high scale) |
| **Token Bucket** | High (Lua script) | Low (2 fields: tokens, last_updated) | **Good**: Native burst support; smooth refill | O(1) | **Strong Alternative** |
| **Generic Cell Rate Algorithm (GCRA)** | High (Lua script) | **Lowest (1 key storing Theoretical Arrival Time TAT)** | **Excellent**: Mathematically optimal; zero clock drift; handles rate + burst natively | O(1) | **SELECTED (Primary)** |

#### Why GCRA (Generic Cell Rate Algorithm)?
GCRA is an adaptation of the leaky bucket algorithm standardized in ATM networks and widely adopted in modern edge gateways (e.g., Stripe, Envoy).
- Instead of maintaining two separate numbers (remaining tokens and last replenishment timestamp), GCRA tracks a single timestamp: the **Theoretical Arrival Time (TAT)**.
- For a limit of $R$ requests per period $P$, emission interval $T = P / R$.
- Burst tolerance $\tau = \text{Burst} \times T$.
- When a request arrives at time $t$:
  - $\text{TAT}_{\text{base}} = \max(t, \text{current TAT})$.
  - $\text{new TAT} = \text{TAT}_{\text{base}} + T$.
  - If $\text{new TAT} - t > \tau + T$: request exceeds burst capacity $\rightarrow$ **DENY (HTTP 429)**.
    - `Retry-After = ceil((new TAT - t - \tau) / 1000)`.
  - Else: $\text{TAT} = \text{new TAT} \rightarrow$ **ALLOW (HTTP 200)**.
- Single atomic Redis Lua script executes GCRA in `< 1ms`.

---

### 6.3 Financial-Grade Usage Metering Architecture

To satisfy the requirement that **every successfully served quote request produces exactly one logical usage record** without degrading gateway latency:

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant GW as FastAPI Gateway
    participant R_Lim as Redis Rate Limiter
    participant R_Stream as Redis Streams (usage_events)
    participant Worker as Durable Metering Worker
    participant PG as PostgreSQL (usage_records & aggregates)

    Client->>GW: GET /v1/quote (with API Key & Idempotency-Key)
    GW->>R_Lim: Eval GCRA Lua Script (RPS, RPM, Monthly Quota)
    alt Rate limit or Quota exceeded
        R_Lim-->>GW: DENIED (Retry-After)
        GW-->>Client: HTTP 429 Too Many Requests
    else Allowed
        R_Lim-->>GW: ALLOWED (Remaining quota)
        GW->>GW: Fetch Quote Data
        GW->>R_Stream: XADD usage_events (req_id, org_id, key_id, timestamp, cost=1)
        GW-->>Client: HTTP 200 OK (Quote + RateLimit Headers)
    end

    loop Asynchronous Durable Batch Processing
        Worker->>R_Stream: XREADGROUP (count=100, block=2000)
        R_Stream-->>Worker: Batch of Usage Events
        Worker->>PG: BEGIN TRANSACTION
        Worker->>PG: INSERT INTO usage_events (event_id, org_id, key_id, ...) ON CONFLICT (event_id) DO NOTHING
        Worker->>PG: UPSERT INTO usage_aggregates (org_id, period, count = count + N)
        Worker->>PG: COMMIT
        Worker->>R_Stream: XACK usage_events
    end
```

#### Consistency & Recovery Guarantees:
1. **At-Least-Once Delivery to Stream**:
   - `XADD` persists to Redis memory and AOF log (`appendfsync everysec`).
2. **Exactly-Once Processing in Database**:
   - Each event carries a deterministic `event_id = UUIDv7` generated by the gateway.
   - Database table `usage_events` has a `UNIQUE(event_id)` primary key constraint.
   - Retries or duplicate worker deliveries hit `ON CONFLICT (event_id) DO NOTHING`.
3. **Monthly Quota Enforcement Synchronization**:
   - Gateway verifies monthly quota atomically in Redis (`INCR quota:org:<org_id>:<month>`).
   - If Redis restarts or drops cache, the **Reconciliation Job** runs periodically (or at startup), recalculates true usage from PostgreSQL `usage_aggregates`, and syncs Redis quota counters.

---

### 6.4 Multi-Tenant RBAC & Isolation Model

#### Roles Matrix:
| Role | Level | Capabilities / Assigned Permissions |
|---|---|---|
| `SUPER_ADMIN` | System | Full platform control across all organizations, plans, and audit logs. |
| `PLATFORM_OPERATOR` | System | Manage platform infrastructure, plans, inspect system health, trigger reconciliation. |
| `ORGANIZATION_OWNER` | Tenant | Manage own organization, billing, plans, create/rotate/revoke keys, invite users. |
| `ORGANIZATION_ADMIN` | Tenant | Create/rotate/revoke keys for own organization, view tenant usage and audit logs. |
| `DEVELOPER` | Tenant | View own tenant API keys, read usage analytics, execute API requests. |
| `READ_ONLY_AUDITOR` | Tenant/System | Read-only access to audit logs and usage metrics; no mutation permitted. |

#### Data-Access Layer Tenant Isolation:
- Every query accessing tenant resources MUST explicitly filter by `organization_id`.
- The `organization_id` is derived strictly from the authenticated security context (verified API key or JWT claim), **never trusted from client URL query params or request bodies without validation**.
- Enforced via repository-level scoped queries and SQLAlchemy session-level filters.

---

## 7. Database Architecture (PostgreSQL 15 Schema Blueprint)

```mermaid
erDiagram
    organizations ||--o{ users : "has"
    organizations ||--o{ api_keys : "owns"
    organizations ||--o{ subscriptions : "holds"
    organizations ||--o{ usage_events : "incurs"
    organizations ||--o{ usage_aggregates : "summarizes"
    organizations ||--o{ audit_logs : "records"

    subscription_plans ||--o{ subscriptions : "defines"
    users ||--o{ user_roles : "assigned"
    roles ||--o{ user_roles : "groups"
    roles ||--o{ role_permissions : "contains"
    permissions ||--o{ role_permissions : "grants"

    organizations {
        uuid id PK
        varchar name
        varchar slug UK
        varchar status
        timestamp created_at
        timestamp updated_at
    }

    subscription_plans {
        uuid id PK
        varchar tier UK
        int rps_limit
        int rpm_limit
        bigint monthly_quota
        boolean burst_enabled
        int burst_capacity
    }

    subscriptions {
        uuid id PK
        uuid organization_id FK
        uuid plan_id FK
        varchar status
        timestamp current_period_start
        timestamp current_period_end
    }

    api_keys {
        uuid id PK
        uuid organization_id FK
        varchar key_id UK
        varchar prefix
        varchar secret_hash
        varchar name
        varchar status
        timestamp expires_at
        timestamp overlap_until
        timestamp created_at
        timestamp revoked_at
    }

    usage_events {
        uuid event_id PK
        uuid organization_id FK
        uuid api_key_id FK
        varchar endpoint
        int status_code
        int response_time_ms
        timestamp recorded_at
    }

    usage_aggregates {
        uuid organization_id FK
        varchar period_bucket PK
        bigint total_requests
        timestamp last_updated_at
    }

    audit_logs {
        uuid id PK
        uuid organization_id FK
        uuid actor_id
        varchar actor_type
        varchar action
        varchar resource_type
        varchar resource_id
        jsonb metadata
        timestamp created_at
    }
```

---

## 8. Failure Modes, Edge Cases & Resilience Strategy

| Failure Scenario | Impact | Mitigation / System Behavior |
|---|---|---|
| **Redis Complete Outage** | Rate limiting & auth cache unavailable | **Fail-Closed on Auth & Quota**: Gateway returns 503 with `Retry-After: 5`. Background connection retry with exponential backoff. Upstream protected backend is safeguarded from unmetered abuse. |
| **PostgreSQL Outage** | Read/write persistence unavailable | Gateway continues serving `/v1/quote` using Redis-cached API keys and queues events into Redis Streams. Worker retries DB flush with exponential backoff. Gateway admin endpoints return 503. |
| **Worker Process Crash** | Usage events queue up in Redis Streams | Events remain durably buffered in Redis Stream. On worker reboot, consumer group acknowledges unacked messages from PEL (Pending Entries List). Zero event loss. |
| **Concurrent Key Rotation** | Race condition between multiple admin requests | Database row-level locking (`SELECT ... FOR UPDATE`) or optimistic concurrency check ensures only one rotation transition is processed per key. |
| **Duplicate Client Retries** | Potential double-counting of requests | Client passes optional `Idempotency-Key` or gateway computes deterministic `event_id` based on `(key_id, request_hash, timestamp_window)`. DB unique index rejects duplicates. |

---

## 9. Performance Engineering & Benchmarking Plan

- **Target Throughput**: 200 RPS baseline per single container; scalable to 1,000+ RPS across multiple Docker instances.
- **Limiter Overhead Target**: Redis roundtrip + Lua execution **p95 < 10ms**, **p99 < 15ms**.
- **Load Testing Framework**: Locust / custom async HTTPX test suite simulating:
  - 100 concurrent workers sending 200–500 RPS.
  - Mix of valid keys, rotated keys in overlap period, revoked keys, and exhausted quota keys.
- **Profiling & Bottlenecks**:
  - Connection pooling (FastAPI asyncpg pool size, Redis connection pool sizing).
  - Profiling Python event loop blocking using `cProfile` and `py-spy`.
  - Benchmarking before/after optimization with documented latency graphs.

---

## 10. Milestone Roadmap & Verification Plan

```mermaid
flowchart LR
    M1[M1: Requirements & DESIGN.md] --> M2[M2: DB Schema & Threat Model]
    M2 --> M3[M3: Docker & Base Skeleton]
    M3 --> M4[M4: Auth & RBAC]
    M4 --> M5[M5: API Key Lifecycle & Rotation]
    M5 --> M6[M6: Distributed Rate Limiter]
    M6 --> M7[M7: Durable Metering & Quotas]
    M7 --> M8[M8: Admin APIs & Analytics]
    M8 --> M9[M9: Security & Failure Testing]
    M9 --> M10[M10: Performance Benchmarks]
    M10 --> M11[M11: CI/CD & Final Review]
    M11 --> M12[M12: Walkthrough & Scenarios]
```

---

## 11. Approval Sign-off

- [ ] Requirements and non-functional targets approved by Stakeholder/Client.
- [ ] Ambiguities Q1–Q5 resolved and accepted.
- [ ] Architecture and GCRA + Redis Stream metering design approved.
- [ ] Ready to proceed to **Milestone 2: Architecture, Threat Model, and Database Design**.
