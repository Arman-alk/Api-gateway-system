# ADR 0001: Selection of Generic Cell Rate Algorithm (GCRA) for Distributed Rate Limiting

**Status:** Accepted  
**Date:** 2026-11-20  
**Context:** QuotaGuard requires a distributed rate limiting engine capable of enforcing per-second (RPS), per-minute (RPM), and monthly limits across multiple stateless FastAPI instances with minimal Redis latency overhead (< 10ms p95).

---

## 1. Context & Problem Statement

A high-performance API gateway must prevent resource starvation and enforce monetization quotas without introducing performance bottlenecks. Distributed rate limiting requires synchronization across nodes. We evaluated four primary algorithms:
1. **Fixed Window Counter**
2. **Sliding Window Log (Redis ZSET)**
3. **Token Bucket**
4. **Generic Cell Rate Algorithm (GCRA)**

## 2. Decision Drivers

- **Correctness & Accuracy**: Prevent boundary burst attacks (e.g. 2x limit at window boundaries).
- **Memory Footprint**: Minimize bytes stored per API key / tenant in Redis memory.
- **Latency & Atomic Execution**: Single round-trip to Redis via atomic Lua script execution.
- **Traffic Shaping**: Smooth burst handling without jitter.

## 3. Options Considered & Trade-Offs

### Option 1: Fixed Window Counter
- *Mechanism*: Simple `INCR key` with TTL.
- *Pros*: Minimal memory (~40 bytes), extremely fast.
- *Cons*: Flawed boundary behavior. A client can send the entire quota in the last second of window $N$ and the entire quota in the first second of window $N+1$, resulting in $2\times$ burst capacity and server overload.
- *Verdict*: **Rejected**.

### Option 2: Sliding Window Log (ZSET)
- *Mechanism*: Record timestamp of every request in a Redis Sorted Set (`ZSET`), remove expired timestamps with `ZREMRANGEBYSCORE`, count remaining with `ZCARD`.
- *Pros*: Mathematically exact sliding window.
- *Cons*: Memory usage scales linearly with request volume $O(N)$. At 100 RPS over 60 seconds, a single key stores 6,000 entries. Latency degrades due to `O(log M + M)` cleanup overhead.
- *Verdict*: **Rejected**.

### Option 3: Token Bucket
- *Mechanism*: Maintain two fields: `remaining_tokens` and `last_replenished_timestamp`.
- *Pros*: Allows burst up to bucket capacity; smooth replenishment.
- *Cons*: Requires updating two state variables and calculating elapsed time floating-point math inside Lua.
- *Verdict*: **Viable alternative, but GCRA provides a cleaner mathematical formulation**.

### Option 4: Generic Cell Rate Algorithm (GCRA)
- *Mechanism*: Adaptation of the leaky bucket algorithm using Theoretical Arrival Time (TAT). Tracks only **one single 64-bit integer timestamp** per rate limiter.
- *Formulation*:
  - Emission interval $T = \text{Period} / \text{Limit}$
  - Burst tolerance $\tau = \text{Burst} \times T$
  - $\text{TAT}_{\text{base}} = \max(\text{now}, \text{TAT})$
  - $\text{new\_TAT} = \text{TAT}_{\text{base}} + T$
  - If $\text{new\_TAT} - \text{now} > \tau + T \implies \textbf{REJECT (429)}$
  - Else $\text{TAT} = \text{new\_TAT} \implies \textbf{ALLOW (200)}$
- *Pros*:
  - Single atomic Redis key per limit tier.
  - Minimal memory overhead (~60 bytes per tenant).
  - Calculates exact sub-second `Retry-After` header deterministically: $\lceil(\text{new\_TAT} - \text{now} - \tau) / 1000\rceil$.
  - Atomic execution in $< 0.8\text{ms}$ via Lua script.
- *Verdict*: **Accepted**.

## 4. Consequences

- **Positive**: Exceptional Redis memory efficiency; predictable latency (< 1ms execution); mathematically sound burst management; standardized by telecom and modern gateways (Envoy, Stripe).
- **Negative**: Clock drift between Redis and application nodes must be minimized (handled by using Redis's own `TIME` command inside Lua script as authoritative clock).
