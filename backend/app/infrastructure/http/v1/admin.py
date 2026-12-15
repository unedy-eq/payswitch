"""@brief Endpoints d'administration paginés et isolés par tenant (`/v1/admin/payments`, `/v1/admin/webhooks`)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.http.deps import AuthenticatedContext, get_authenticated_context
from app.infrastructure.http.v1.payments import PaymentResponse
from app.infrastructure.persistence.database import get_db
from app.infrastructure.persistence.models import Payment, WebhookDelivery

router = APIRouter(prefix="/v1/admin", tags=["admin"])


class PaginatedPaymentsResponse(BaseModel):
    """@brief Réponse paginée des paiements appartenant exclusivement au tenant authentifié."""

    items: list[PaymentResponse]
    total: int
    limit: int
    offset: int


class WebhookDeliveryResponse(BaseModel):
    """@brief Vue publique d'une tentative de livraison webhook sortant sans aucun secret."""

    id: uuid.UUID
    payment_id: uuid.UUID
    event_type: str
    status: str
    attempts: int
    last_http_status: int | None
    next_retry_at: datetime | None
    created_at: datetime


class PaginatedWebhooksResponse(BaseModel):
    """@brief Réponse paginée des webhooks sortants appartenant exclusivement au tenant authentifié."""

    items: list[WebhookDeliveryResponse]
    total: int
    limit: int
    offset: int


class PaymentListQuery:
    """@brief Paramètres de pagination et de filtrage pour `GET /v1/admin/payments`."""

    def __init__(
        self,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        status_filter: str | None = Query(default=None, alias="status", max_length=20),
        provider: str | None = Query(default=None, max_length=30),
        country: str | None = Query(default=None, min_length=2, max_length=2),
        currency: str | None = Query(default=None, min_length=3, max_length=3),
        mode: str | None = Query(default=None, max_length=10),
    ) -> None:
        """@brief Normalise la pagination bornée et les filtres optionnels des paiements.

        @param limit Nombre maximal d'éléments retournés (1 à 100).
        @param offset Décalage de pagination (>= 0).
        @param status_filter Filtre optionnel sur le statut du paiement.
        @param provider Filtre optionnel sur le slug du prestataire.
        @param country Filtre optionnel sur le code pays ISO-2.
        @param currency Filtre optionnel sur la devise ISO-4217.
        @param mode Filtre optionnel sur l'environnement (`live` ou `test`).
        """
        self.limit = limit
        self.offset = offset
        self.status = status_filter.strip().upper() if status_filter and status_filter.strip() else None
        self.provider = provider.strip().lower() if provider and provider.strip() else None
        self.country = country.strip().upper() if country and country.strip() else None
        self.currency = currency.strip().upper() if currency and currency.strip() else None
        self.mode = mode.strip().lower() if mode and mode.strip() else None


class WebhookListQuery:
    """@brief Paramètres de pagination et de filtrage pour `GET /v1/admin/webhooks`."""

    def __init__(
        self,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        status_filter: str | None = Query(default=None, alias="status", max_length=20),
        event_type: str | None = Query(default=None, max_length=40),
        payment_id: uuid.UUID | None = Query(default=None),
    ) -> None:
        """@brief Normalise la pagination bornée et les filtres optionnels des webhooks.

        @param limit Nombre maximal d'éléments retournés (1 à 100).
        @param offset Décalage de pagination (>= 0).
        @param status_filter Filtre optionnel sur le statut de livraison Outbox.
        @param event_type Filtre optionnel sur le type d'événement webhook.
        @param payment_id Filtre optionnel sur l'identifiant UUID du paiement associé.
        """
        self.limit = limit
        self.offset = offset
        self.status = status_filter.strip().upper() if status_filter and status_filter.strip() else None
        self.event_type = event_type.strip() if event_type and event_type.strip() else None
        self.payment_id = payment_id


def _payment_to_response(payment: Payment) -> PaymentResponse:
    """@brief Convertit un enregistrement ORM `Payment` en vue publique normalisée.

    @param payment Instance ORM `Payment` issue de la base de données.
    @return Schéma `PaymentResponse` sans données sensibles internes.
    """
    return PaymentResponse(
        id=payment.id,
        status=payment.status,
        mode=payment.mode,
        amount=payment.amount,
        currency=payment.currency,
        country=payment.country,
        payment_method=payment.payment_method,
        provider=payment.provider,
        provider_reference=payment.provider_reference,
        checkout_url=payment.checkout_url,
        failover_used=len(payment.failover_history) > 0,
        metadata=dict(payment.metadata_json),
        created_at=payment.created_at,
        updated_at=payment.updated_at,
    )


def _webhook_to_response(delivery: WebhookDelivery) -> WebhookDeliveryResponse:
    """@brief Convertit un enregistrement ORM `WebhookDelivery` en vue publique sécurisée.

    @param delivery Instance ORM `WebhookDelivery` issue de la base de données.
    @return Schéma `WebhookDeliveryResponse` expurgé de tout secret.
    """
    return WebhookDeliveryResponse(
        id=delivery.id,
        payment_id=delivery.payment_id,
        event_type=delivery.event_type,
        status=delivery.status,
        attempts=delivery.attempts,
        last_http_status=delivery.last_http_status,
        next_retry_at=delivery.next_retry_at,
        created_at=delivery.created_at,
    )


@router.get("/payments", response_model=PaginatedPaymentsResponse)
async def list_admin_payments(
    query: PaymentListQuery = Depends(),
    ctx: AuthenticatedContext = Depends(get_authenticated_context), db: AsyncSession = Depends(get_db),
) -> PaginatedPaymentsResponse:
    """@brief Liste les paiements du tenant authentifié avec filtres, tri décroissant et pagination bornée.

    @param query Paramètres validés de pagination et de filtrage.
    @param ctx Contexte d'authentification portant le `tenant_id` serveur.
    @param db Session asynchrone SQLAlchemy.
    @return Page de paiements strictement isolée au tenant authentifié.
    """
    filters: list[Any] = [Payment.tenant_id == ctx.tenant_id]
    if ctx.mode == "test":
        filters.append(Payment.mode == "test")
    if query.status is not None:
        filters.append(Payment.status == query.status)
    if query.provider is not None:
        filters.append(Payment.provider == query.provider)
    if query.country is not None:
        filters.append(Payment.country == query.country)
    if query.currency is not None:
        filters.append(Payment.currency == query.currency)
    if query.mode is not None:
        filters.append(Payment.mode == query.mode)

    total = int((await db.execute(select(func.count(Payment.id)).where(*filters))).scalar_one())
    stmt = (
        select(Payment)
        .where(*filters)
        .order_by(Payment.created_at.desc(), Payment.id.desc())
        .limit(query.limit)
        .offset(query.offset)
    )
    rows = (await db.execute(stmt)).scalars().all()
    return PaginatedPaymentsResponse(
        items=[_payment_to_response(row) for row in rows],
        total=total,
        limit=query.limit,
        offset=query.offset,
    )


@router.get("/webhooks", response_model=PaginatedWebhooksResponse)
async def list_admin_webhooks(
    query: WebhookListQuery = Depends(),
    ctx: AuthenticatedContext = Depends(get_authenticated_context), db: AsyncSession = Depends(get_db),
) -> PaginatedWebhooksResponse:
    """@brief Liste les livraisons webhook du tenant authentifié avec filtres et pagination bornée.

    @param query Paramètres validés de pagination et de filtrage.
    @param ctx Contexte d'authentification portant le `tenant_id` serveur.
    @param db Session asynchrone SQLAlchemy.
    @return Page de livraisons webhook strictement isolée au tenant authentifié.
    """
    filters: list[Any] = [WebhookDelivery.tenant_id == ctx.tenant_id]
    if query.status is not None:
        filters.append(WebhookDelivery.status == query.status)
    if query.event_type is not None:
        filters.append(WebhookDelivery.event_type == query.event_type)
    if query.payment_id is not None:
        filters.append(WebhookDelivery.payment_id == query.payment_id)

    count_stmt = select(func.count(WebhookDelivery.id))
    rows_stmt = select(WebhookDelivery)
    if ctx.mode == "test":
        count_stmt = count_stmt.join(Payment, WebhookDelivery.payment_id == Payment.id)
        rows_stmt = rows_stmt.join(Payment, WebhookDelivery.payment_id == Payment.id)
        filters.append(Payment.mode == "test")

    total = int((await db.execute(count_stmt.where(*filters))).scalar_one())
    stmt = (
        rows_stmt.where(*filters)
        .order_by(WebhookDelivery.created_at.desc(), WebhookDelivery.id.desc())
        .limit(query.limit)
        .offset(query.offset)
    )
    rows = (await db.execute(stmt)).scalars().all()
    return PaginatedWebhooksResponse(
        items=[_webhook_to_response(row) for row in rows],
        total=total,
        limit=query.limit,
        offset=query.offset,
    )
