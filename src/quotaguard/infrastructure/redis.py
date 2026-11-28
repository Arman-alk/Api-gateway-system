"""Redis asynchronous client connection pool and lifecycle management."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import redis.asyncio as aioredis
from redis.asyncio import Redis
from redis.asyncio.connection import Connection

from quotaguard.core.config import get_settings

if TYPE_CHECKING:
    RedisType = Redis[Any]
else:
    RedisType = Redis


_redis_pool: aioredis.ConnectionPool[Connection] | None = None
_redis_client: RedisType | None = None


def get_redis_pool() -> aioredis.ConnectionPool[Connection]:
    """Return or initialize the singleton Redis connection pool."""
    global _redis_pool
    if _redis_pool is None:
        settings = get_settings()
        _redis_pool = aioredis.ConnectionPool.from_url(
            settings.redis_url,
            max_connections=settings.redis_pool_size,
            decode_responses=True,
        )
    return _redis_pool


def get_redis_client() -> RedisType:
    """Return an active asynchronous Redis client from the shared connection pool."""
    global _redis_client
    if _redis_client is None:
        pool = get_redis_pool()
        _redis_client = Redis(
            connection_pool=pool,
            decode_responses=True,
        )
    return _redis_client


async def close_redis_connections() -> None:
    """Close Redis connection pool gracefully on application shutdown."""
    global _redis_pool, _redis_client
    if _redis_client is not None:
        await _redis_client.close()
        _redis_client = None
    if _redis_pool is not None:
        await _redis_pool.disconnect()
        _redis_pool = None


async def ping_redis() -> bool:
    """Verify active Redis connectivity."""
    try:
        client = get_redis_client()
        result = await client.ping()
        return bool(result)
    except Exception:
        return False
