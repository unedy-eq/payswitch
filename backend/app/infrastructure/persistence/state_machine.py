"""@brief Transition atomique des paiements sous verrou pessimiste `SELECT ... FOR UPDATE`."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.state_machine import can_transition
from app.infrastructure.persistence.models import Payment


async def transition_payment_status(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    payment_id: uuid.UUID,
    target_status: str,
    provider_fee: int | None = None,
    net_amount: int | None = None,
) -> tuple[Payment | None, bool]:
    """@brief Met à jour le statut d'un paiement sous verrou pessimiste (`FOR UPDATE`).

    @param session Session SQLAlchemy asynchrone active.
    @param tenant_id Identifiant du tenant propriétaire (anti-IDOR).
    @param payment_id Identifiant UUID du paiement.
    @param target_status Nouveau statut cible.
    @param provider_fee Commission éventuelle remontée par le PSP.
    @param net_amount Montant net crédité éventuel remonté par le PSP.
    @return Tuple `(payment, changed)` : `changed=True` uniquement si la transition a eu lieu.
    """
    stmt = select(Payment).where(Payment.id == payment_id, Payment.tenant_id == tenant_id).with_for_update()
    payment = (await session.execute(stmt)).scalar_one_or_none()
    if payment is None:
        return None, False

    if payment.status == target_status or not can_transition(payment.status, target_status):
        return payment, False

    payment.status = target_status
    if provider_fee is not None:
        payment.provider_fee = provider_fee
    if net_amount is not None:
        payment.net_amount = net_amount
    payment.updated_at = datetime.now(UTC)
    await session.flush()
    return payment, True
