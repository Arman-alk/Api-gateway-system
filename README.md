# QuotaGuard

Enterprise-grade Multi-Tenant API Access, Distributed Rate Limiting, and Monetization Engine.

## Features
- **Security-First API Key Authentication**: 256-bit cryptographically secure keys, keyed HMAC-SHA256 digests, constant-time verification, zero plaintext key storage.
- **Zero-Downtime Key Rotation**: Seamless dual-key rotation with configurable grace periods.
- **Distributed GCRA Rate Limiter**: High-precision Generic Cell Rate Algorithm executed atomically in Redis with sub-millisecond overhead.
- **Financial-Grade Request Metering**: Durable asynchronous event streaming via Redis Streams and PostgreSQL idempotency.
- **Multi-Tenant RBAC**: Strict tenant isolation across 6 enterprise roles and explicit permissions.
- **High Performance**: Designed to sustain 200+ RPS with p95 limiter overhead < 10ms.

## Architecture
See [DESIGN.md](file:///d:/code/Api%20gateway/DESIGN.md) and [DATABASE_DESIGN.md](file:///d:/code/Api%20gateway/DATABASE_DESIGN.md).
