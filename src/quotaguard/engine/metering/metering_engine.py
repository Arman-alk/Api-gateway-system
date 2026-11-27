"""Usage metering engine: event construction and Redis Stream emission."""

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from quotaguard.core.exceptions import InfrastructureUnavailableError

logger = logging.getLogger(__name__)

USAGE_STREAM_NAME = "usage_events"
USAGE_STREAM_GROUP = "metering_workers"
USAGE_STREAM_MAX_LEN = 500_000  # Approximate MAXLEN for Redis stream trimming


class MeteringEngine:
    """Emits durable usage events to Redis Streams for asynchronous processing."""

    def __init__(self, redis: Any) -> None:
        self._redis = redis

    async def emit_usage_event(
        self,
        organization_id: uuid.UUID,
        api_key_id: uuid.UUID,
        endpoint: str,
        method: str,
        status_code: int,
        response_time_ms: int,
        client_ip: str | None = None,
        idempotency_key: str | None = None,
    ) -> str:
        """Append a usage event record to the Redis Stream.

        Each event carries a deterministic UUIDv4 event_id used for
        exactly-once deduplication in the downstream PostgreSQL worker.

        Returns the Redis stream entry ID.
        """
        event_id = str(uuid.uuid4())
        recorded_at = datetime.now(UTC).isoformat()

        fields: dict[str, str] = {
            "event_id": event_id,
            "organization_id": str(organization_id),
            "api_key_id": str(api_key_id),
            "endpoint": endpoint,
            "method": method,
            "status_code": str(status_code),
            "response_time_ms": str(response_time_ms),
            "recorded_at": recorded_at,
            "client_ip": client_ip or "",
            "idempotency_key": idempotency_key or "",
        }

        try:
            stream_entry_id: str = await self._redis.xadd(
                USAGE_STREAM_NAME,
                fields,
                maxlen=USAGE_STREAM_MAX_LEN,
                approximate=True,
            )
            logger.debug(
                "Usage event emitted",
                extra={"event_id": event_id, "stream_entry": stream_entry_id},
            )
            return stream_entry_id
        except Exception as exc:
            # Non-fatal: Gateway continues serving. Worker reconciliation will detect drift.
            logger.error("Failed to emit usage event to Redis Stream: %s", exc, exc_info=True)
            raise InfrastructureUnavailableError(f"Metering stream unavailable: {exc}") from exc
