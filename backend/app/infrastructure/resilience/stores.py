"""@brief Implémentations Solo (RAM) et HA (Redis) pour Circuit Breaker et cache OAuth PSP."""

from __future__ import annotations

import json
import time
from typing import Any

from app.domain.entities import CircuitSnapshot, CircuitStatus


class InMemoryCircuitStore:
    """@brief Store en mémoire locale de l'état du Circuit Breaker (Mode Solo)."""

    def __init__(self) -> None:
        """@brief Initialise le dictionnaire d'états par slug PSP."""
        self._states: dict[str, CircuitSnapshot] = {}

    async def get(self, key: str) -> CircuitSnapshot:
        """@brief Retourne l'état courant du circuit ou `CLOSED` par défaut."""
        return self._states.get(key, CircuitSnapshot())

    async def set(self, key: str, snapshot: CircuitSnapshot) -> None:
        """@brief Enregistre le nouvel état du circuit."""
        self._states[key] = snapshot


class RedisCircuitStore:
    """@brief Store distribué Redis pour partager l'état du Circuit Breaker entre instances HA."""

    def __init__(self, redis_client: Any, ttl_seconds: int = 3600) -> None:
        """@brief Initialise le store Redis avec une durée d'expiration de sécurité."""
        self._redis = redis_client
        self._ttl = ttl_seconds

    async def get(self, key: str) -> CircuitSnapshot:
        """@brief Lit le snapshot JSON du circuit depuis Redis."""
        raw = await self._redis.get(f"payswitch:cb:{key}")
        if not raw:
            return CircuitSnapshot()
        data = json.loads(raw)
        return CircuitSnapshot(
            status=CircuitStatus(data.get("status", CircuitStatus.CLOSED.value)),
            failure_count=int(data.get("failure_count", 0)),
            opened_at_epoch=data.get("opened_at_epoch"),
        )

    async def set(self, key: str, snapshot: CircuitSnapshot) -> None:
        """@brief Sérialise et persiste le snapshot du circuit dans Redis."""
        payload = json.dumps(
            {
                "status": snapshot.status.value,
                "failure_count": snapshot.failure_count,
                "opened_at_epoch": snapshot.opened_at_epoch,
            }
        )
        await self._redis.set(f"payswitch:cb:{key}", payload, ex=self._ttl)


class InMemoryTokenCache:
    """@brief Cache en mémoire locale des tokens OAuth PSP temporaires (Mode Solo)."""

    def __init__(self) -> None:
        """@brief Initialise le dictionnaire `(token, expires_at)`."""
        self._items: dict[str, tuple[str, float]] = {}

    async def get_token(self, cache_key: str) -> str | None:
        """@brief Retourne le token s'il n'est pas expiré, sinon le supprime et retourne `None`."""
        entry = self._items.get(cache_key)
        if entry is None:
            return None
        token, expires_at = entry
        if time.time() >= expires_at:
            self._items.pop(cache_key, None)
            return None
        return token

    async def set_token(self, cache_key: str, token: str, ttl_seconds: int) -> None:
        """@brief Stocke un token OAuth avec marge de sécurité de 30s avant expiration."""
        safe_ttl = max(5, ttl_seconds - 30)
        self._items[cache_key] = (token, time.time() + safe_ttl)


class RedisTokenCache:
    """@brief Cache distribué Redis pour partager les tokens OAuth PSP entre instances HA."""

    def __init__(self, redis_client: Any) -> None:
        """@brief Initialise le cache avec un client Redis asynchrone."""
        self._redis = redis_client

    async def get_token(self, cache_key: str) -> str | None:
        """@brief Lit le token depuis Redis."""
        val = await self._redis.get(f"payswitch:tok:{cache_key}")
        if val is None:
            return None
        return val.decode("utf-8") if isinstance(val, bytes) else str(val)

    async def set_token(self, cache_key: str, token: str, ttl_seconds: int) -> None:
        """@brief Persiste le token OAuth dans Redis avec marge de sécurité de 30s."""
        safe_ttl = max(5, ttl_seconds - 30)
        await self._redis.set(f"payswitch:tok:{cache_key}", token, ex=safe_ttl)
