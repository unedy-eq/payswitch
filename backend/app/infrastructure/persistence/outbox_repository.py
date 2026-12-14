"""@brief Repository Outbox SQLAlchemy (`FOR UPDATE SKIP LOCKED`) et boucle Solo intégrée."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.domain.entities import OutboxJob
from app.infrastructure.persistence.models import WebhookDelivery


class SqlAlchemyOutboxRepository:
    """@brief Implémentation PostgreSQL/SQLite de `OutboxRepositoryPort` sans dépendance Redis."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        """@brief Initialise le repository avec la fabrique de sessions asynchrones."""
        self._session_factory = session_factory

    async def claim_due_jobs(self, batch_size: int = 20) -> list[OutboxJob]:
        """@brief Verrouille les livraisons échues (`QUEUED` / `RETRYING`) via `SKIP LOCKED`."""
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            stmt = (
                select(WebhookDelivery)
                .where(
                    WebhookDelivery.status.in_(("QUEUED", "RETRYING")),
                    or_(
                        WebhookDelivery.next_retry_at.is_(None),
                        WebhookDelivery.next_retry_at <= now,
                    ),
                )
                .order_by(WebhookDelivery.created_at.asc())
                .limit(batch_size)
                .with_for_update(skip_locked=True)
            )
            rows = (await session.execute(stmt)).scalars().all()
            jobs: list[OutboxJob] = []
            for row in rows:
                row.status = "PROCESSING"
                jobs.append(
                    OutboxJob(
                        id=row.id,
                        tenant_id=row.tenant_id,
                        payment_id=row.payment_id,
                        event_type=row.event_type,
                        payload=dict(row.payload),
                        attempts=row.attempts,
                        next_retry_at=row.next_retry_at,
                    )
                )
            await session.commit()
            return jobs

    async def mark_delivered(self, job_id: uuid.UUID, http_status: int) -> None:
        """@brief Passe une livraison Outbox au statut `DELIVERED`."""
        async with self._session_factory() as session:
            row = await session.get(WebhookDelivery, job_id)
            if row is not None:
                row.status = "DELIVERED"
                row.attempts += 1
                row.last_http_status = http_status
                row.next_retry_at = None
                await session.commit()

    async def schedule_retry(
        self,
        job_id: uuid.UUID,
        *,
        attempts: int,
        http_status: int | None,
        next_retry_at: datetime | None,
        dead_letter: bool,
    ) -> None:
        """@brief Programme la prochaine tentative ou bascule vers `DEAD_LETTER`."""
        async with self._session_factory() as session:
            row = await session.get(WebhookDelivery, job_id)
            if row is not None:
                row.attempts = attempts
                row.last_http_status = http_status
                row.next_retry_at = next_retry_at
                row.status = "DEAD_LETTER" if dead_letter else "RETRYING"
                await session.commit()
