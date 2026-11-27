# ADR 0002: Structured API Keys and Keyed HMAC-SHA256 Storage

**Status:** Accepted  
**Date:** 2026-11-20  
**Context:** API keys are the primary authentication mechanism for QuotaGuard's protected endpoints. The storage format must prevent exposure during database dumps, defend against timing attacks, support fast lookup, and allow zero-downtime rotation.

---

## 1. Context & Problem Statement

Storing API keys in plaintext or using fast unsalted hashes (MD5, plain SHA-256) is a critical security vulnerability. If a database dump is compromised, all customer credentials are leaked. Conversely, using slow password hashes like Argon2 or bcrypt for every API request adds 50–100ms latency to the gateway fast-path, violating the < 10ms SLA.

Furthermore, if the raw key is purely a hash with no prefix or identifier, locating the key in the database requires either:
1. Indexing the computed hash (reveals hash equality; vulnerable to dictionary attacks without keying).
2. Scanning every active key in the database ($O(N)$ full table scan).

## 2. Decision Drivers

- **Zero Plaintext Storage**: Plaintext key shown strictly once to the client upon generation.
- **Leak-Resistant Hashing**: Database dumps must not allow offline dictionary or rainbow-table attacks.
- **Sub-Millisecond Verification**: Fast cryptographic verification compatible with high-throughput API gateways.
- **Timing Attack Resistance**: Protection against byte-by-byte timing side-channel attacks.
- **$O(1)$ Database & Cache Lookup**: Instant identification of incoming keys.

## 3. Options Considered & Trade-Offs

### Option 1: Store Plaintext Key
- *Verdict*: **Strictly Rejected**. Violates fundamental security standards.

### Option 2: Argon2 / bcrypt / PBKDF2 Password Hashing
- *Pros*: Extreme resilience against offline brute-forcing.
- *Cons*: CPU-intensive by design. Each verification takes 50–150ms of CPU time, crippling gateway throughput to under 20 RPS per core.
- *Verdict*: **Rejected for machine-to-machine API gateway traffic**.

### Option 3: Keyed HMAC-SHA256 with Structured Public Identifier
- *Key Format*:
  $$\text{"qg\_live\_"} \parallel \text{key\_id (12-char public ID)} \parallel \text{"\_"} \parallel \text{secret (43-char 256-bit CSPRNG hex/base62)}$$
- *Storage Model*:
  - Database stores `key_id`, `prefix`, and $\text{secret\_hash} = \text{HMAC-SHA256}_{K_{\text{pepper}}}(\text{secret})$.
  - Master $K_{\text{pepper}}$ is kept strictly out-of-band in environment variables / secret manager.
- *Lookup & Verification*:
  - Extract `key_id` $\implies$ $O(1)$ indexed lookup in PostgreSQL / Redis.
  - Compute `HMAC-SHA256(pepper, incoming_secret)`.
  - Verify match using constant-time comparison `secrets.compare_digest()`.
- *Verdict*: **Accepted**.

## 4. Consequences

- **Positive**: Sub-microsecond cryptographic verification; database compromise without $K_{\text{pepper}}$ renders dumps useless; instant $O(1)$ lookup; structured key prefix simplifies token scanning in Git/GitHub secret scanning.
- **Negative**: Key pepper compromise compromises integrity; pepper rotation requires re-hashing key digests.
