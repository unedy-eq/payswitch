"""@brief Limitation de débit (fenêtre glissante en mémoire Solo ou Redis HA)."""

from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from typing import Any


class InMemoryRateLimiter:
    """@brief Implémentation légère en mémoire pour le Mode Solo et les tests unitaires."""

    def __init__(self) -> None:
        """@brief Initialise les files de timestamps par clé."""
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    async def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """@brief Applique une fenêtre glissante exacte en mémoire."""
        now = time.monotonic()
        cutoff = now - window_seconds
        bucket = self._buckets[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= limit:
            retry_after = max(1, int(window_seconds - (now - bucket[0])) + 1)
            return False, retry_after

        bucket.append(now)
        return True, 0


class RedisRateLimiter:
    """@brief Implémentation distribuée à fenêtre glissante sur Redis (Mode HA)."""

    def __init__(self, redis_client: Any) -> None:
        """@brief Initialise le rate-limiter avec un client `redis.asyncio.Redis`."""
        self._redis = redis_client

    async def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """@brief Vérifie le quota par sorted set Redis atomique."""
        now = time.time()
        redis_key = f"payswitch:rl:{key}"
        pipe = self._redis.pipeline()
        pipe.zremrangebyscore(redis_key, 0, now - window_seconds)
        pipe.zcard(redis_key)
        pipe.zadd(redis_key, {f"{now}:{uuid.uuid4().hex[:8]}": now})
        pipe.expire(redis_key, window_seconds + 1)
        results = await pipe.execute()
        current_count = int(results[1])
        if current_count >= limit:
            return False, window_seconds
        return True, 0
