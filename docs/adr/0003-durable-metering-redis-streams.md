# ADR 0003: Durable Usage Metering via Redis Streams and Idempotent Worker

**Status:** Accepted  
**Date:** 2026-11-20  
**Context:** QuotaGuard must account for every successfully served `/v1/quote` request with financial-grade precision without sacrificing the target 200+ RPS gateway throughput.

---

## 1. Context & Problem Statement

Financial-grade metering requires that every served billable request creates exactly one usage ledger entry. A naive approach performs a synchronous database `INSERT` into PostgreSQL on every request. However:
- At 200+ RPS, synchronous database writes exhaust connection pools.
- PostgreSQL transaction commits add 10–40ms of latency per request.
- Database write stalls directly degrade client-facing response times.

Conversely, purely in-memory counters in Redis risk data loss if Redis crashes before persisting to disk.

## 2. Decision Drivers

- **Zero-Loss Durability**: Requests must not vanish on worker or application crashes.
- **Latency Protection**: Request-response cycle overhead for metering must remain < 2ms.
- **Deduplication & Idempotency**: Network retries, duplicate client attempts, or worker restarts must not double-count usage.
- **Auditability**: Complete non-repudiation and traceability of billable events.

## 3. Options Considered & Trade-Offs

### Option 1: Synchronous PostgreSQL Writes in API Route
- *Pros*: Immediate ACID consistency.
- *Cons*: Stalls client request latency; creates database write bottlenecks; limits vertical and horizontal scaling.
- *Verdict*: **Rejected**.

### Option 2: Pure Redis In-Memory Counter Aggregation
- *Pros*: Extremely fast (< 0.5ms).
- *Cons*: Lacks durability; uncommitted state lost if Redis restarts; zero audit trail of individual requests.
- *Verdict*: **Rejected**.

### Option 3: Redis Streams (`XADD`) + Idempotent Background Consumer Group
- *Pipeline*:
  1. Gateway serves request and emits event to Redis Stream `usage_events` via `XADD` with deterministic `event_id` (UUIDv7).
  2. Redis persists stream with Append-Only File (`appendfsync everysec`).
  3. Standalone metering worker process reads stream via `XREADGROUP` in batches of 100–500.
  4. Worker executes a single PostgreSQL batch transaction:
     ```sql
     INSERT INTO usage_events (event_id, organization_id, api_key_id, ...)
     ON CONFLICT (event_id) DO NOTHING;
     
     INSERT INTO usage_aggregates (organization_id, period_bucket, total_requests, successful_requests, ...)
     VALUES (...)
     ON CONFLICT (organization_id, period_bucket)
     DO UPDATE SET total_requests = usage_aggregates.total_requests + EXCLUDED.total_requests, ...;
     ```
  5. Upon database transaction commit, worker sends `XACK` to Redis Stream.
- *Pros*:
  - Sub-millisecond gateway overhead (`XADD` takes ~0.2ms).
  - High database throughput via bulk batch inserts.
  - Exactly-once semantics achieved through at-least-once stream delivery + database primary key idempotency.
  - Pending Entries List (PEL) guarantees automatic crash recovery without event loss.
- *Verdict*: **Accepted**.

## 4. Consequences

- **Positive**: Blazing fast gateway response times; bulletproof accounting; resilient to worker crashes; scalable to thousands of RPS.
- **Negative**: Read-your-writes latency for usage metrics is asynchronous (settlement delay ~100–500ms).
