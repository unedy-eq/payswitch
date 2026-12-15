"""@brief Polling de secours borné pour les paiements PENDING sur PSP sans webhook fiable (ex. MTN MoMo)."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.application.plugin_loader import ProviderNotFoundError, ProviderRegistry
from app.domain.ports import BasePaymentProvider, SecretCipherPort
from app.infrastructure.persistence.models import Payment, ProviderConfig, WebhookDelivery
from app.infrastructure.persistence.state_machine import transition_payment_status
from app.infrastructure.security.crypto import CryptoDecryptionError

logger = logging.getLogger(__name__)

POLLING_SCHEDULE_SECONDS: tuple[int, ...] = (15, 45, 120)
POLLING_MAX_AGE_SECONDS = 900
_TERMINAL_STATUSES: frozenset[str] = frozenset({"SUCCEEDED", "FAILED", "CANCELLED"})
_DEFAULT_MAX_TRACKED_ATTEMPTS = 10_000


@dataclass(frozen=True)
class _PollTask:
    """@brief Tâche de polling préparée hors session DB avant l'appel réseau au PSP."""

    payment_id: uuid.UUID
    tenant_id: uuid.UUID
    provider: str
    mode: str
    provider_reference: str
    credentials: dict[str, str]
    adapter: BasePaymentProvider


def _ensure_utc(value: datetime) -> datetime:
    """@brief Normalise un horodatage naïf ou local en UTC explicite (compatibilité SQLite async).

    @param value Horodatage à normaliser.
    @return Horodatage avec fuseau `UTC`.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def is_payment_due_for_poll(created_at: datetime, attempts: int, *, now: datetime | None = None) -> bool:
    """@brief Détermine si un paiement PENDING est éligible au prochain palier de polling.

    @param created_at Date de création du paiement.
    @param attempts Nombre de tentatives de polling déjà effectuées.
    @param now Horodatage de référence optionnel (UTC par défaut).
    @return `True` si le palier courant est atteint et sous la limite des 3 essais, sinon `False`.
    """
    if attempts < 0 or attempts >= len(POLLING_SCHEDULE_SECONDS):
        return False

    ref = _ensure_utc(now if now is not None else datetime.now(UTC))
    created_utc = _ensure_utc(created_at)
    return (ref - created_utc).total_seconds() >= POLLING_SCHEDULE_SECONDS[attempts]


def _build_webhook_payload(payment: Payment, event_type: str, created_at: datetime) -> dict[str, Any]:
    """@brief Construit la charge utile JSON normalisée pour la table Outbox `WebhookDelivery`.

    @param payment Paiement mis à jour en statut terminal.
    @param event_type Type d'événement normalisé (ex. `payment.succeeded`).
    @param created_at Horodatage UTC de génération de l'événement.
    @return Dictionnaire prêt à être persisté dans `WebhookDelivery.payload`.
    """
    return {
        "event_id": str(uuid.uuid4()),
        "type": event_type,
        "created_at": created_at.isoformat(),
        "data": {
            "payment_id": str(payment.id),
            "status": payment.status,
            "amount": payment.amount,
            "currency": payment.currency,
            "country": payment.country,
            "provider": payment.provider,
            "provider_reference": payment.provider_reference,
            "provider_fee": payment.provider_fee,
            "net_amount": payment.net_amount,
            "metadata": payment.metadata_json,
        },
    }


class PendingPaymentPoller:
    """@brief Interroge périodiquement les PSP à polling de secours pour synchroniser les paiements PENDING."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        registry: ProviderRegistry,
        cipher: SecretCipherPort,
        *,
        max_tracked_attempts: int = _DEFAULT_MAX_TRACKED_ATTEMPTS,
    ) -> None:
        """@brief Initialise le poller avec ses dépendances d'infrastructure et son compteur borné.

        @param session_factory Fabrique de sessions SQLAlchemy asynchrones.
        @param registry Registre des connecteurs PSP chargés.
        @param cipher Service de déchiffrement des clés API PSP.
        @param max_tracked_attempts Plafond mémoire du dictionnaire de suivi des tentatives.
        """
        self._session_factory = session_factory
        self._registry = registry
        self._cipher = cipher
        self._max_tracked_attempts = max(1, max_tracked_attempts)
        self._attempts: dict[uuid.UUID, int] = {}

    def _record_attempt(self, payment_id: uuid.UUID) -> int:
        """@brief Incrémente le compteur mémoire borné de tentatives pour un paiement donné.

        @param payment_id Identifiant UUID du paiement.
        @return Nouveau nombre total de tentatives enregistrées.
        """
        if payment_id not in self._attempts and len(self._attempts) >= self._max_tracked_attempts:
            oldest_key = next(iter(self._attempts))
            self._attempts.pop(oldest_key, None)
        next_attempts = self._attempts.get(payment_id, 0) + 1
        self._attempts[payment_id] = next_attempts
        return next_attempts

    async def _load_due_tasks(
        self,
        fallback_slugs: list[str],
        ref_now: datetime,
        batch_size: int,
    ) -> list[_PollTask]:
        """@brief Charge un lot borné de paiements PENDING éligibles et déchiffre leurs clés en session courte.

        @param fallback_slugs Slugs des PSP nécessitant le polling de secours.
        @param ref_now Horodatage UTC de référence.
        @param batch_size Nombre maximal de paiements sélectionnés.
        @return Liste de tâches `_PollTask` prêtes à être exécutées hors session DB.
        """
        cutoff = ref_now - timedelta(seconds=POLLING_MAX_AGE_SECONDS)
        exhausted_ids = [
            pid for pid, count in self._attempts.items() if count >= len(POLLING_SCHEDULE_SECONDS)
        ]

        stmt = select(Payment).where(
            Payment.status == "PENDING",
            Payment.provider.in_(fallback_slugs),
            Payment.provider_reference.is_not(None),
            Payment.created_at >= cutoff,
        )
        if exhausted_ids:
            stmt = stmt.where(Payment.id.not_in(exhausted_ids))
        stmt = stmt.order_by(Payment.created_at.asc()).limit(batch_size)

        tasks: list[_PollTask] = []
        async with self._session_factory() as db:
            payments = (await db.execute(stmt)).scalars().all()
            for payment in payments:
                attempts = self._attempts.get(payment.id, 0)
                provider_ref = payment.provider_reference
                if not provider_ref or not is_payment_due_for_poll(payment.created_at, attempts, now=ref_now):
                    continue

                cfg_stmt = select(ProviderConfig).where(
                    ProviderConfig.tenant_id == payment.tenant_id,
                    ProviderConfig.provider == payment.provider,
                    ProviderConfig.mode == payment.mode,
                    ProviderConfig.is_active.is_(True),
                )
                config = (await db.execute(cfg_stmt)).scalar_one_or_none()
                if config is None:
                    self._record_attempt(payment.id)
                    logger.warning(
                        "Configuration PSP active introuvable pour le polling du paiement %s.",
                        payment.id,
                    )
                    continue

                try:
                    credentials = self._cipher.decrypt(
                        config.encrypted_credentials,
                        key_version=config.key_version,
                        tenant_id=payment.tenant_id,
                        provider=payment.provider,
                    )
                    adapter = self._registry.get(payment.provider)
                except (CryptoDecryptionError, ProviderNotFoundError) as exc:
                    self._record_attempt(payment.id)
                    logger.warning(
                        "Préparation polling impossible pour le paiement %s (%s).",
                        payment.id,
                        type(exc).__name__,
                    )
                    continue

                tasks.append(
                    _PollTask(
                        payment_id=payment.id,
                        tenant_id=payment.tenant_id,
                        provider=payment.provider,
                        mode=payment.mode,
                        provider_reference=provider_ref,
                        credentials=credentials,
                        adapter=adapter,
                    )
                )
        return tasks

    async def _apply_terminal_status(
        self,
        task: _PollTask,
        new_status: str,
        ref_now: datetime,
    ) -> bool:
        """@brief Applique la transition terminale et écrit l'Outbox dans une session DB courte isolée.

        @param task Tâche de polling ayant retourné un statut terminal.
        @param new_status Statut terminal normalisé (`SUCCEEDED`, `FAILED`, `CANCELLED`).
        @param ref_now Horodatage UTC de référence.
        @return `True` si la transition et l'Outbox ont été validées en base, sinon `False`.
        """
        async with self._session_factory() as db:
            try:
                updated, changed = await transition_payment_status(
                    db,
                    tenant_id=task.tenant_id,
                    payment_id=task.payment_id,
                    target_status=new_status,
                )
                if not changed or updated is None:
                    await db.rollback()
                    self._attempts.pop(task.payment_id, None)
                    return False

                event_type = f"payment.{new_status.lower()}"
                db.add(
                    WebhookDelivery(
                        tenant_id=updated.tenant_id,
                        payment_id=updated.id,
                        event_type=event_type,
                        payload=_build_webhook_payload(updated, event_type, ref_now),
                    )
                )
                await db.commit()
                self._attempts.pop(task.payment_id, None)
                return True
            except Exception as exc:
                await db.rollback()
                logger.warning(
                    "Échec de persistance de la transition pour le paiement %s (%s).",
                    task.payment_id,
                    type(exc).__name__,
                )
                return False

    async def poll_due_payments(self, *, now: datetime | None = None, batch_size: int = 20) -> int:
        """@brief Traite un lot de paiements PENDING éligibles sur les PSP à polling de secours.

        @param now Horodatage de référence optionnel (UTC par défaut).
        @param batch_size Nombre maximal de paiements inspectés par cycle.
        @return Nombre de paiements ayant transité vers un statut terminal.
        """
        fallback_slugs = [
            manifest.slug for manifest in self._registry.list_manifests() if manifest.requires_polling_fallback
        ]
        if not fallback_slugs:
            return 0

        ref_now = _ensure_utc(now if now is not None else datetime.now(UTC))
        tasks = await self._load_due_tasks(fallback_slugs, ref_now, batch_size)
        transitioned = 0

        for task in tasks:
            self._record_attempt(task.payment_id)
            try:
                raw_status = await task.adapter.get_payment_status(
                    task.credentials,
                    task.mode,
                    task.provider_reference,
                )
            except Exception as exc:
                logger.warning(
                    "Erreur réseau ou PSP lors du polling de %s pour le paiement %s (%s).",
                    task.provider,
                    task.payment_id,
                    type(exc).__name__,
                )
                continue

            new_status = raw_status.strip().upper()
            if new_status not in _TERMINAL_STATUSES:
                continue

            if await self._apply_terminal_status(task, new_status, ref_now):
                transitioned += 1

        return transitioned
