# QuotaGuard — Limitations, Operational Risks & Consistency Model

**Version:** 1.0.0  
**Applies To:** Initial production release (v0.1.x)

---

## 1. Consistency Limitations

### 1.1 Metering Settlement Delay
Metering is asynchronous by design. Usage events are written to Redis Streams and settled into PostgreSQL by the background worker approximately **100–500ms** after the request is served.

> **Impact**: Usage queries immediately after a burst of requests may underreport consumption by the number of unsettled events. This is by design — the alternative (synchronous DB writes) would add 20–40ms to every request response.

### 1.2 Quota Drift on Redis Restart
Redis monthly quota counters (`quota:org:<id>:<period>`) are in-memory. If Redis restarts without a durable AOF snapshot, the counter can read as 0 until the reconciliation job re-syncs it from PostgreSQL aggregates.

> **Mitigation**: Configure Redis with `appendonly yes` and `appendfsync everysec`. The reconciliation job corrects drift within one cycle (default: 60 seconds).

### 1.3 At-Least-Once Metering Delivery
Redis Streams with consumer groups provide at-least-once delivery. The PostgreSQL worker uses `ON CONFLICT (event_id) DO NOTHING` for exactly-once storage semantics — but this requires the event_id to be stable across retries.

> **Limitation**: If the gateway is killed mid-request after the Redis `XADD` but before returning HTTP 200 to the client, the client may retry and the event may be duplicated in the stream. The DB idempotency key will deduplicate it, but the quota counter may have been incremented twice.

---

## 2. Security Limitations

### 2.1 Key Pepper Rotation
If the `QUOTAGUARD_KEY_PEPPER` secret is rotated, all existing stored HMAC digests become invalid. A pepper rotation requires re-hashing all stored key secrets — which requires a one-time re-verification migration strategy. This is not currently automated.

### 2.2 JWT Clock Skew
JWT expiration checks rely on server clocks. If a worker or gateway node has significant clock skew (> 60s), tokens may be accepted past their true expiry or rejected prematurely.

> **Mitigation**: Synchronize all container clocks via NTP.

### 2.3 Admin Endpoint Rate Limiting
Admin endpoints (`/admin/*`) are not currently rate-limited. A credential-stuffing attack against `/admin/auth/login` could make unlimited attempts.

> **Recommendation**: Add per-IP login attempt throttling and account lockout after N failures before production deployment.

---

## 3. Scaling Limitations

### 3.1 Single Metering Worker
A single metering worker instance is provided. Under very high throughput (> 10,000 RPS), the worker may fall behind the stream, causing Redis Stream memory growth.

> **Mitigation**: Scale the worker horizontally using the existing Redis consumer group model — multiple workers automatically partition stream entries.

### 3.2 Single PostgreSQL Write Path
The metering worker writes all usage events to a single PostgreSQL primary. At extreme scale, this becomes a write bottleneck.

> **Mitigation**: Partition `usage_events` by `organization_id` range or month, or introduce TimescaleDB hypertables for the time-series data.

### 3.3 No Connection Pooling Proxy
Direct `asyncpg` connections from multiple gateway instances to PostgreSQL can exhaust server connection limits. Under 10+ instances, a connection pooler (PgBouncer) is recommended.

---

## 4. Operational Risks

| Risk | Severity | Mitigation |
|---|---|---|
| Redis MAXMEMORY exhaustion evicts quota keys | High | Configure `maxmemory-policy noeviction` for quota Redis; use a separate Redis instance for volatile cache data |
| PostgreSQL primary failure | Critical | Use PostgreSQL streaming replication with automatic failover (e.g. Patroni) |
| Metering worker crash with large PEL | Medium | Monitor Pending Entries List (PEL) size; implement dead-letter queue for unprocessable events |
| `.env` file committed to git | Critical | Use pre-commit hooks to scan for `.env` files; use external secret management (Vault, AWS Secrets Manager) |
