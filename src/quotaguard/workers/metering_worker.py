"""Durable metering background worker: consumes Redis Stream events, persists to PostgreSQL."""

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from quotaguard.core.config import get_settings
from quotaguard.core.logging import setup_logging
from quotaguard.engine.metering.metering_engine import USAGE_STREAM_GROUP, USAGE_STREAM_NAME
from quotaguard.infrastructure.database import get_sessionmaker
from quotaguard.infrastructure.models import UsageEventModel
from quotaguard.infrastructure.redis import get_redis_client
from quotaguard.repositories.postgres import PostgresUsageRepository

logger = logging.getLogger(__name__)

BATCH_SIZE = 100
BLOCK_MS = 2000  # Block Redis XREADGROUP for 2s before retry
CONSUMER_NAME = "metering_worker_01"


async def _ack_stream(redis: Any, stream_ids: list[str]) -> None:
    """Wrapper to safely acknowledge processed stream events."""
    await redis.xack(USAGE_STREAM_NAME, USAGE_STREAM_GROUP, *stream_ids)


async def ensure_stream_group() -> None:
    """Create the consumer group if it doesn't exist yet."""
    redis = get_redis_client()
    try:
        await redis.xgroup_create(USAGE_STREAM_NAME, USAGE_STREAM_GROUP, id="0", mkstream=True)
        logger.info("Consumer group '%s' created.", USAGE_STREAM_GROUP)
    except Exception as exc:
        if "BUSYGROUP" in str(exc):
            logger.info("Consumer group '%s' already exists.", USAGE_STREAM_GROUP)
        else:
            raise


async def process_batch(messages: list[Any]) -> int:
    """Idempotently persist a batch of stream messages to PostgreSQL.

    Uses ON CONFLICT (event_id) DO NOTHING semantics for exactly-once delivery.
    Returns count of events processed.
    """
    if not messages:
        return 0

    redis = get_redis_client()
    session_factory = get_sessionmaker()

    # Collect entries to insert
    events_to_insert: list[UsageEventModel] = []
    stream_ids_to_ack: list[str] = []

    for _stream_name, entries in messages:
        for entry_id, fields in entries:
            stream_ids_to_ack.append(entry_id)
            try:
                event = UsageEventModel(
                    event_id=uuid.UUID(fields["event_id"]),
                    organization_id=uuid.UUID(fields["organization_id"]),
                    api_key_id=uuid.UUID(fields["api_key_id"]),
                    endpoint=fields.get("endpoint", "/v1/quote"),
                    method=fields.get("method", "GET"),
                    status_code=int(fields.get("status_code", 200)),
                    response_time_ms=int(fields.get("response_time_ms", 0)),
                    client_ip=fields.get("client_ip") or None,
                    idempotency_key=fields.get("idempotency_key") or None,
                    recorded_at=datetime.fromisoformat(fields["recorded_at"]),
                )
                events_to_insert.append(event)
            except (KeyError, ValueError) as exc:
                logger.error("Skipping malformed event: %s — %s", entry_id, exc)

    if not events_to_insert:
        # Acknowledge even if events were malformed to avoid infinite re-delivery
        if stream_ids_to_ack:
            await _ack_stream(redis, stream_ids_to_ack)
        return 0

    # Batch persist with idempotency
    async with session_factory() as session:
        try:
            usage_repo = PostgresUsageRepository(session)
            await usage_repo.record_events_batch(events_to_insert)

            # Update monthly aggregates
            period_bucket = datetime.now(UTC).strftime("%Y-%m")
            # Group by org_id for aggregation
            org_counts: dict[uuid.UUID, int] = {}
            for ev in events_to_insert:
                org_counts[ev.organization_id] = org_counts.get(ev.organization_id, 0) + 1

            for org_id, count in org_counts.items():
                await usage_repo.increment_aggregate(
                    organization_id=org_id,
                    period_bucket=period_bucket,
                    total=count,
                    successful=count,
                    rate_limited=0,
                )

            await session.commit()

            # ACK only after successful DB commit
            await _ack_stream(redis, stream_ids_to_ack)
            logger.info("Processed %d usage events.", len(events_to_insert))
            return len(events_to_insert)

        except Exception as exc:
            await session.rollback()
            logger.error("Failed to persist batch: %s", exc, exc_info=True)
            # Do NOT ack — events remain in PEL and will be re-delivered
            return 0


async def run_worker() -> None:
    """Main worker loop: continuously drain Redis Stream and persist to PostgreSQL."""
    settings = get_settings()
    setup_logging(level="DEBUG" if settings.debug else "INFO")
    logger.info("Metering worker starting up...")

    await ensure_stream_group()
    redis = get_redis_client()

    while True:
        try:
            messages = await redis.xreadgroup(
                groupname=USAGE_STREAM_GROUP,
                consumername=CONSUMER_NAME,
                streams={USAGE_STREAM_NAME: ">"},
                count=BATCH_SIZE,
                block=BLOCK_MS,
            )
            if messages:
                await process_batch(messages)

        except asyncio.CancelledError:
            logger.info("Worker task cancelled — shutting down.")
            break
        except Exception as exc:
            logger.error("Worker loop error: %s", exc, exc_info=True)
            await asyncio.sleep(5)


if __name__ == "__main__":
    asyncio.run(run_worker())
