"""@brief Dispatcher Outbox transactionnel avec retries exponentiels et jitter cryptographique."""

from __future__ import annotations

import json
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

import httpx

from app.domain.entities import OutboxJob
from app.domain.ports import OutboxRepositoryPort

RETRY_BACKOFF_SECONDS: tuple[int, ...] = (10, 60, 300, 1800, 7200)


def compute_next_retry_at(attempt: int, *, now: datetime | None = None) -> tuple[datetime | None, bool]:
    """@brief Calcule la date du prochain essai avec backoff exponentiel et jitter [0..20 %].

    @param attempt Numéro de tentative qui vient d'échouer (`1` à `5`).
    @param now Horodatage de référence UTC.
    @return Tuple `(next_retry_at, is_dead_letter)`.
    """
    if attempt >= len(RETRY_BACKOFF_SECONDS):
        return None, True
    base_delay = RETRY_BACKOFF_SECONDS[max(0, attempt - 1)]
    jitter_ratio = int.from_bytes(os.urandom(2), "big") / 65535.0
    delay_seconds = base_delay + int(base_delay * 0.2 * jitter_ratio)
    ref = now or datetime.now(UTC)
    return ref + timedelta(seconds=delay_seconds), False


class OutboxDispatcher:
    """@brief Exécute les livraisons de webhooks sortants depuis l'Outbox (Solo ou Worker HA)."""

    def __init__(
        self,
        *,
        repository: OutboxRepositoryPort,
        http_client: httpx.AsyncClient,
        signature_fn: Callable[[int, bytes, str], str],
        url_validator_fn: Callable[[str], str],
    ) -> None:
        """@brief Injecte le repository Outbox, le client HTTP mutualisé et les fonctions de sécurité."""
        self._repo = repository
        self._client = http_client
        self._sign = signature_fn
        self._validate_url = url_validator_fn

    async def process_batch(
        self,
        *,
        target_resolver: Callable[[uuid.UUID], Awaitable[tuple[str, str] | None]],
        batch_size: int = 20,
    ) -> int:
        """@brief Traite un lot de tâches Outbox arrivées à échéance.

        @param target_resolver Coroutine retournant `(webhook_url, webhook_secret)` par `tenant_id`.
        @param batch_size Nombre max de jobs verrouillés par cycle.
        @return Nombre de jobs traités dans ce cycle.
        """
        jobs: list[OutboxJob] = await self._repo.claim_due_jobs(batch_size=batch_size)
        for job in jobs:
            await self._deliver_single(job, target_resolver)
        return len(jobs)

    async def _deliver_single(
        self,
        job: OutboxJob,
        target_resolver: Callable[[uuid.UUID], Awaitable[tuple[str, str] | None]],
    ) -> None:
        """@brief Envoie un webhook signé HMAC et met à jour son statut dans l'Outbox."""
        target = await target_resolver(job.tenant_id)
        if target is None:
            await self._repo.schedule_retry(
                job.id, attempts=job.attempts + 1, http_status=None, next_retry_at=None, dead_letter=True
            )
            return

        webhook_url, webhook_secret = target
        try:
            safe_url = self._validate_url(webhook_url)
        except ValueError:
            await self._repo.schedule_retry(
                job.id, attempts=job.attempts + 1, http_status=None, next_retry_at=None, dead_letter=True
            )
            return

        raw_body = json.dumps(job.payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ts = int(time.time())
        signature = self._sign(ts, raw_body, webhook_secret)
        headers = {
            "Content-Type": "application/json",
            "X-PaySwitch-Event": job.event_type,
            "X-PaySwitch-Timestamp": str(ts),
            "X-PaySwitch-Signature": signature,
        }

        next_attempt = job.attempts + 1
        http_status: int | None = None
        try:
            resp = await self._client.post(safe_url, content=raw_body, headers=headers, timeout=10.0)
            http_status = resp.status_code
            if 200 <= resp.status_code < 300:
                await self._repo.mark_delivered(job.id, resp.status_code)
                return
        except httpx.HTTPError:
            pass

        next_at, is_dead = compute_next_retry_at(next_attempt)
        await self._repo.schedule_retry(
            job.id,
            attempts=next_attempt,
            http_status=http_status,
            next_retry_at=next_at,
            dead_letter=is_dead,
        )
