"""@brief Circuit Breaker (`CLOSED`/`OPEN`/`HALF_OPEN`) et Bulkhead par PSP (zéro-pause)."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from app.domain.entities import CircuitSnapshot, CircuitStatus
from app.domain.ports import CircuitStateStorePort


class CircuitOpenError(RuntimeError):
    """@brief Levée en < 1 ms lorsque le circuit d'un PSP est ouvert pour basculer au suivant."""


class BulkheadFullError(RuntimeError):
    """@brief Levée lorsque le quota d'appels concurrents vers un PSP est saturé."""


class CircuitBreaker:
    """@brief Protège l'orchestrateur contre les pannes en cascade d'un PSP défaillant."""

    def __init__(
        self,
        store: CircuitStateStorePort,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 60.0,
    ) -> None:
        """@brief Configure le seuil d'ouverture et le délai de récupération du Circuit Breaker.

        @param store Backend d'état partagé (`InMemoryCircuitStore` Solo ou `RedisCircuitStore` HA).
        @param failure_threshold Nombre d'échecs consécutifs avant ouverture du circuit.
        @param recovery_timeout_seconds Durée en secondes avant passage en `HALF_OPEN`.
        """
        self._store = store
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds

    async def allow_request(self, provider: str) -> bool:
        """@brief Détermine en < 10 ms si un appel vers `provider` est autorisé.

        @param provider Slug du prestataire PSP.
        @return `True` si le circuit est `CLOSED` ou prêt pour une sonde `HALF_OPEN`.
        """
        snap = await self._store.get(provider)
        if snap.status == CircuitStatus.CLOSED:
            return True
        if snap.status == CircuitStatus.OPEN and snap.opened_at_epoch is not None:
            elapsed = time.time() - snap.opened_at_epoch
            if elapsed >= self._recovery_timeout:
                await self._store.set(
                    provider,
                    CircuitSnapshot(
                        status=CircuitStatus.HALF_OPEN,
                        failure_count=snap.failure_count,
                        opened_at_epoch=snap.opened_at_epoch,
                    ),
                )
                return True
            return False
        return snap.status == CircuitStatus.HALF_OPEN

    async def record_success(self, provider: str) -> None:
        """@brief Réinitialise le circuit à `CLOSED` après un appel PSP réussi.

        @param provider Slug du prestataire PSP.
        """
        await self._store.set(provider, CircuitSnapshot(status=CircuitStatus.CLOSED, failure_count=0))

    async def record_failure(self, provider: str) -> CircuitSnapshot:
        """@brief Incrémente les échecs et ouvre le circuit dès que le seuil est atteint.

        @param provider Slug du prestataire PSP.
        @return Nouvel état `CircuitSnapshot` enregistré.
        """
        snap = await self._store.get(provider)
        failures = snap.failure_count + 1
        if snap.status == CircuitStatus.HALF_OPEN or failures >= self._failure_threshold:
            new_snap = CircuitSnapshot(
                status=CircuitStatus.OPEN,
                failure_count=failures,
                opened_at_epoch=time.time(),
            )
        else:
            new_snap = CircuitSnapshot(
                status=CircuitStatus.CLOSED,
                failure_count=failures,
                opened_at_epoch=None,
            )
        await self._store.set(provider, new_snap)
        return new_snap


class ProviderBulkhead:
    """@brief Isole la concurrence maximale par PSP pour éviter qu'un PSP lent bloque les autres."""

    def __init__(self, max_concurrent_per_provider: int = 25) -> None:
        """@brief Initialise les sémaphores d'isolation par prestataire.

        @param max_concurrent_per_provider Nombre maximal d'appels HTTP simultanés par PSP.
        """
        self._limit = max_concurrent_per_provider
        self._semaphores: dict[str, asyncio.Semaphore] = defaultdict(lambda: asyncio.Semaphore(self._limit))

    @asynccontextmanager
    async def acquire(self, provider: str, wait_seconds: float = 0.05) -> AsyncIterator[None]:
        """@brief Acquiert un slot d'exécution pour `provider` sans bloquer indéfiniment.

        @param provider Slug du prestataire PSP.
        @param wait_seconds Temps d'attente max avant de rejeter (`BulkheadFullError`).
        @throws BulkheadFullError Si le PSP a déjà atteint sa limite de concurrence.
        """
        sem = self._semaphores[provider]
        try:
            await asyncio.wait_for(sem.acquire(), timeout=wait_seconds)
        except TimeoutError as exc:
            raise BulkheadFullError(f"Concurrence maximale atteinte pour le prestataire {provider!r}.") from exc
        try:
            yield
        finally:
            sem.release()
