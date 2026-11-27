# QuotaGuard — Comprehensive Threat Model

**Document Version:** 1.0.0  
**Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)  
**Standard Compliance:** OWASP API Security Top 10 (2023), NIST SP 800-57, RFC 2104 (HMAC)  
**Target:** Production Multi-Tenant API Gateway & Monetization Engine  

---

## 1. System Assets & Trust Boundaries

### 1.1 Critical Assets
1. **API Keys & Secrets**: Cryptographic credentials enabling access to quotas and services.
2. **Key Pepper**: Out-of-band master secret used to compute HMAC-SHA256 digests.
3. **Usage & Metering Ledgers**: Financial-grade request accounting records determining billing and quota consumption.
4. **Tenant Isolation Data**: Organization boundaries, permissions, and administrative credentials.
5. **Protected Backend (Quote Service)**: Computing resources and business logic shielded by the gateway.

### 1.2 Trust Boundaries & Data Flow
```mermaid
flowchart TD
    subgraph Untrusted_Internet [Untrusted Internet Zone]
        Client[External API Consumers]
        Attacker[Adversary / Competitor]
    end

    subgraph DMZ_Boundary [Edge / Network Boundary]
        LB[TLS Reverse Proxy / Load Balancer]
    end

    subgraph Service_Boundary [Application Trust Boundary]
        Gateway[QuotaGuard FastAPI Instances]
        Worker[Metering Background Workers]
    end

    subgraph Data_Boundary [Data & State Trust Boundary]
        RedisAuth[(Redis Cache & Limiter)]
        Postgres[(PostgreSQL 15 Database)]
    end

    Client -->|TLS 1.3 / X-API-Key| LB
    Attacker -->|Brute force / Timing / DDoS| LB
    LB --> Gateway
    Gateway --> RedisAuth
    Gateway --> Postgres
    Worker --> RedisAuth
    Worker --> Postgres
```

---

## 2. STRIDE Threat Analysis & Defense Architecture

### 2.1 Spoofing Identity

| Threat ID | Threat Description | Attack Vector | Technical Countermeasure / Mitigation |
|---|---|---|---|
| **T-SP-01** | **API Key Forgery / Guessing** | Attacker attempts to forge or brute-force valid API keys. | Keys generate **256 bits of cryptographically secure pseudo-random entropy** using Python's `secrets.token_bytes(32)`. Search space is $2^{256} \approx 1.15 \times 10^{77}$ combinations, rendering brute-force attacks computationally infeasible under known physics. |
| **T-SP-02** | **Admin JWT Spoofing / Signature Bypass** | Attacker crafts forged JWTs with `alg: none` or invalid signatures to impersonate `SUPER_ADMIN`. | JWT verification strictly enforces `algorithms=["HS256"]` with asymmetric/symmetric verification keys stored in environment secrets; tokens without matching signatures are immediately rejected. Tokens expire within 15 minutes; refresh tokens are stored hashed. |
| **T-SP-03** | **Key Impersonation via Partial Matches** | Malformed or prefix-only key matches an existing record. | Keys are structured as `qg_live_<key_id>_<secret>`. The `key_id` is looked up, but access is **only granted if and only if** the secret portion's HMAC matches the database digest. |

### 2.2 Tampering with Data

| Threat ID | Threat Description | Attack Vector | Technical Countermeasure / Mitigation |
|---|---|---|---|
| **T-TA-01** | **Redis Rate-Limiter State Manipulation** | Concurrent requests attempt race conditions to under-report usage or reset counters. | Rate-limiting uses an **atomic Redis Lua script** executing GCRA (Generic Cell Rate Algorithm). Lua scripts execute atomically in Redis single-threaded engine, preventing race conditions or concurrent counter rollbacks. |
| **T-TA-02** | **Usage Metering Event Tampering** | Manipulating event payloads to under-bill or discard usage records. | Gateway signs and timestamps events with unique `UUIDv7` event identifiers before appending to Redis Streams (`XADD`). Metering workers perform deduplication via PostgreSQL `UNIQUE(event_id)` constraints. |
| **T-TA-03** | **Parameter Tampering / SQL Injection** | Injecting malicious SQL through organization or key identifiers. | Strictly use **SQLAlchemy 2.0 async ORM with parameterized queries**; zero raw SQL string concatenation. UUID parameters are validated using Pydantic v2 schemas before reaching repositories. |

### 2.3 Repudiation

| Threat ID | Threat Description | Attack Vector | Technical Countermeasure / Mitigation |
|---|---|---|---|
| **T-RE-01** | **Admin Denies Mutating Plan / Key** | An admin revokes a customer key or alters quotas and denies action. | An immutable `audit_logs` table records every administrative mutation: `actor_id`, `actor_type`, `action`, `resource_type`, `resource_id`, `client_ip`, and `before/after` delta state. |
| **T-RE-02** | **Client Disputes Billable Usage** | Tenant claims usage records are fabricated or duplicated. | Every usage record in `usage_events` contains request ID, client API key ID, timestamp, HTTP status, and duration. Correlated gateway access logs support complete non-repudiation. |

### 2.4 Information Disclosure

| Threat ID | Threat Description | Attack Vector | Technical Countermeasure / Mitigation |
|---|---|---|---|
| **T-ID-01** | **Database Dump Exposes Customer Keys** | SQL injection or backup leak exposes the PostgreSQL `api_keys` table. | **Zero Plaintext Key Storage**. Secrets are stored as `HMAC-SHA256(pepper, secret)`. Even with a full database dump, an attacker cannot reverse the HMAC without the out-of-band `QUOTAGUARD_KEY_PEPPER` environment secret. |
| **T-ID-02** | **Timing Attack on Key Verification** | Attacker measures string comparison duration byte-by-byte to deduce key hashes. | All cryptographic comparisons use constant-time comparison `secrets.compare_digest(stored_digest, calculated_digest)`. Response times do not correlate with character match positions. |
| **T-ID-03** | **Tenant Data Leakage via Cross-Tenant Query** | Tenant A queries usage or keys belonging to Tenant B by guessing UUIDs. | **Enforced Scoped Queries**: Every database query joins on `organization_id` derived exclusively from verified authentication context. URL parameters specifying `organization_id` are validated against user's authorized tenant scope; mismatches return HTTP 403 / 404. |
| **T-ID-04** | **Verbose Error Disclosures** | Gateway exceptions leak database connection strings, stack traces, or internal IPs. | Custom global exception handler catches unhandled exceptions, logs full stack traces internally with correlation IDs, and returns sanitized RFC 7807 problem details to clients. |

### 2.5 Denial of Service (DoS)

| Threat ID | Threat Description | Attack Vector | Technical Countermeasure / Mitigation |
|---|---|---|---|
| **T-DS-01** | **Distributed Quota Exhaustion / DDoS** | Botnet floods `/v1/quote` to exhaust upstream quote service. | Multi-tier GCRA rate limiter enforces strict per-second, per-minute, and monthly limits before upstream execution. Redis checks return HTTP 429 in < 1ms, preventing backend resource exhaustion. |
| **T-DS-02** | **Redis Resource Exhaustion via Sliding Logs** | Generating millions of unique requests fills Redis memory. | We deliberately **rejected Sliding Window Log (`ZSET`)** in favor of **GCRA**, which requires only **one 64-bit integer timestamp per key**, bounding Redis memory consumption to $O(\text{active\_keys})$. |
| **T-DS-03** | **Database Connection Starvation via Usage Writes** | High request volume locks database connections on synchronous inserts. | Usage recording is buffered asynchronously via **Redis Streams**; background worker flushes batches of 100–500 events in single bulk transactions, isolating the gateway request loop from database write contention. |

### 2.6 Elevation of Privilege

| Threat ID | Threat Description | Attack Vector | Technical Countermeasure / Mitigation |
|---|---|---|---|
| **T-EP-01** | **Tenant User Grants Self SUPER_ADMIN Role** | Malicious tenant admin calls PATCH `/admin/users/{id}/role`. | Strict hierarchical RBAC: Only `SUPER_ADMIN` can assign system-level roles (`SUPER_ADMIN`, `PLATFORM_OPERATOR`). Role assignments check caller permissions via declarative FastAPI dependency injection (`require_permission("roles:assign")`). |
| **T-EP-02** | **Revoked Key Access During Cache Latency** | A compromised key is used immediately after revocation before cache expires. | When a key is revoked via `DELETE /admin/keys/{id}`, the service executes an **atomic cache eviction** in Redis (`DEL key_cache:{key_id}`) synchronously before returning HTTP 200 to the admin. Subsequent requests immediately hit DB or miss cache and are rejected. |
| **T-EP-03** | **Replay Attacks during Key Rotation Overlap** | Attacker captures old key during rotation grace window. | The overlap window is strictly bounded (e.g. 24–72 hours max). Emergency revocation explicitly sets `status = REVOKED` and clears Redis cache, immediately invalidating both the active and rotating keys if compromised. |

---

## 3. Cryptographic Specification & Proofs

### 3.1 Key Generation Entropy
- Cryptographically secure pseudo-random number generator (CSPRNG): `os.urandom(32)` via Python `secrets`.
- Entropy: $256\text{ bits} = 32\text{ bytes}$.
- Representation: Base62 or URL-safe hex string formatted as:
  $$\text{Key} = \text{"qg\_live\_"} \parallel \text{key\_id (12 chars)} \parallel \text{"\_"} \parallel \text{secret (43 chars)}$$
- The `key_id` serves as a public routing token (safe for logging and indexing).
- The `secret` is the confidential bearer component.

### 3.2 HMAC-SHA256 Derivation
$$\text{Stored Digest} = \text{HMAC-SHA256}_{K_{\text{pepper}}}(\text{secret})$$
- Where $K_{\text{pepper}}$ is a 256-bit high-entropy secret passed via environment variable `QUOTAGUARD_KEY_PEPPER`.
- Key properties:
  1. **Pre-image resistance**: Computationally impossible to derive $\text{secret}$ from $\text{Stored Digest}$.
  2. **Second pre-image resistance**: Impossible to find another secret producing the same digest.
  3. **Collision resistance**: Negligible probability of collision ($2^{-128}$ birthday bound).
  4. **Keyed**: Unlike unkeyed SHA-256, rainbow tables and offline GPU cracking are useless without $K_{\text{pepper}}$.

---

## 4. Fail-Open vs. Fail-Closed Security Policy

```mermaid
flowchart TD
    Req[Incoming Request] --> AuthCheck{Auth / Key Verification}
    
    AuthCheck -->|Redis/DB Down| FailAuth[FAIL-CLOSED: HTTP 503 Service Unavailable]
    AuthCheck -->|Invalid / Expired / Revoked| RejectAuth[REJECT: HTTP 401 Unauthorized]
    AuthCheck -->|Valid| RateCheck{Distributed Rate Limit Check}
    
    RateCheck -->|Limit Exceeded| RejectRate[REJECT: HTTP 429 Too Many Requests]
    RateCheck -->|Redis Limiter Unavailable| PolicyCheck{System Failure Policy}
    
    PolicyCheck -->|STRICT_SECURITY / Default| FailLimit[FAIL-CLOSED: HTTP 503 Quota Engine Unavailable]
    PolicyCheck -->|DEGRADED_AVAILABILITY| DegradedLimit[FAIL-OPEN WITH LOCAL RATELIMIT: 5 RPS Emergency In-Memory Guard]
    
    RateCheck -->|Within Limits| Upstream[Serve Request: GET /v1/quote]
    Upstream --> Meter[Emit Event to Stream]
```

- **Authentication & Authorization**: **STRICTLY FAIL-CLOSED**. If credential verification cannot be performed due to database or Redis failure, requests are rejected with HTTP 503.
- **Quota & Metering**: **STRICTLY FAIL-CLOSED**. Monetized requests cannot proceed without quota verification.

---

## 5. Security Verification Checkpoints

In subsequent milestones, the following automated tests will be enforced:
1. `test_security_key_generation_entropy`: Validate keys have ≥ 256 bits entropy and CSPRNG source.
2. `test_security_zero_plaintext_in_db`: Inspect database rows to verify plaintext secrets are never written.
3. `test_security_hmac_timing_attack_resistance`: Benchmark verification timing consistency using `secrets.compare_digest`.
4. `test_security_cross_tenant_isolation`: Execute concurrent operations where Tenant A attempts reading Tenant B's keys, plans, and metrics.
5. `test_security_revocation_cache_purge`: Verify immediate rejection of revoked keys within 5ms across multiple nodes.
