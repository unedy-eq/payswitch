"""@file payments.py
@brief Endpoints unifiés de création, consultation et remboursement de paiements (`/v1/payments`).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.initiate_payment import (
    NoCompatibleProviderError,
    UpstreamProvidersUnavailableError,
    invoke_finalize_selection,
)
from app.application.plugin_loader import ProviderNotFoundError
from app.domain.currencies import get_currency_decimals
from app.domain.entities import PaymentCandidate
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.deps import AuthenticatedContext, get_authenticated_context, get_container
from app.infrastructure.persistence.database import get_db
from app.infrastructure.persistence.models import Payment, ProviderConfig, WebhookDelivery
from app.infrastructure.persistence.state_machine import transition_payment_status
from app.infrastructure.security.auth import validate_redirect_url
from app.infrastructure.security.crypto import CryptoDecryptionError

router = APIRouter(prefix="/v1/payments", tags=["payments"])


class CustomerInput(BaseModel):
    """@brief Coordonnées minimales de l'acheteur (minimisation RGPD/APDP)."""

    email: str | None = Field(default=None, max_length=180)
    phone: str | None = Field(default=None, max_length=40)
    first_name: str | None = Field(default=None, max_length=80)
    last_name: str | None = Field(default=None, max_length=80)


class CreatePaymentRequest(BaseModel):
    """@brief Requête unifiée de création de paiement multi-PSP."""

    amount: int = Field(..., gt=0)
    currency: str = Field(..., min_length=3, max_length=3)
    country: str = Field(..., min_length=2, max_length=2)
    description: str = Field(..., min_length=1, max_length=255)
    return_url: str = Field(..., min_length=8, max_length=500)
    cancel_url: str | None = Field(default=None, max_length=500)
    payment_method: str | None = Field(default=None, max_length=30)
    preferred_provider: str | None = Field(default=None, max_length=30)
    customer: CustomerInput = Field(default_factory=CustomerInput)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RefundRequest(BaseModel):
    """@brief Requête de remboursement total ou partiel."""

    amount: int | None = Field(default=None, gt=0)
    reason: str | None = Field(default=None, max_length=200)


class PaymentResponse(BaseModel):
    """@brief Schéma de réponse unifié indépendant du prestataire choisi."""

    id: uuid.UUID
    status: str
    mode: str
    amount: int
    currency: str
    country: str
    payment_method: str | None
    provider: str
    provider_reference: str | None
    checkout_url: str | None
    failover_used: bool
    metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime


def _to_response(payment: Payment) -> PaymentResponse:
    """@brief Convertit un ORM `Payment` en réponse API normalisée."""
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


def _ensure_idempotent_match(
    existing: Payment, *, mode: str, amount: int, currency: str, country: str
) -> PaymentResponse:
    """@brief Retourne le paiement existant si les paramètres correspondent, sinon lève HTTP 409.

    @param existing Enregistrement `Payment` déjà persisté pour `(tenant_id, idempotency_key)`.
    @param mode Environnement attendu (`test` ou `live`).
    @param amount Montant attendu en plus petite unité monétaire.
    @param currency Code devise ISO-4217 normalisé en majuscules.
    @param country Code pays ISO-2 normalisé en majuscules.
    @return Réponse API normalisée du paiement existant.
    @throws HTTPException 409 (`IDEMPOTENCY_CONFLICT`) si les paramètres divergent.
    """
    if (
        existing.mode != mode
        or existing.amount != amount
        or existing.currency != currency
        or existing.country != country
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "IDEMPOTENCY_CONFLICT",
                "message": "Idempotency-Key déjà utilisée avec des paramètres différents.",
            },
        )
    return _to_response(existing)


@router.post("", response_model=PaymentResponse, status_code=status.HTTP_201_CREATED)
async def create_payment(
    payload: CreatePaymentRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> PaymentResponse:
    """@brief Initie un paiement unifié avec idempotence stricte, routage et Circuit Breaker."""
    if not idempotency_key or not idempotency_key.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_REQUEST", "message": "Header Idempotency-Key obligatoire."},
        )
    idem = idempotency_key.strip()
    if len(idem) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_REQUEST", "message": "Idempotency-Key ne doit pas dépasser 128 caractères."},
        )
    currency_code = payload.currency.upper()
    country_code = payload.country.upper()

    try:
        get_currency_decimals(currency_code)
        strict_https = container.settings.app_env in {"production", "staging"}
        safe_return_url = validate_redirect_url(payload.return_url, require_https=strict_https)
        safe_cancel_url = (
            validate_redirect_url(payload.cancel_url, require_https=strict_https)
            if payload.cancel_url is not None
            else None
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_REQUEST", "message": str(exc)},
        ) from exc

    existing_stmt = select(Payment).where(Payment.tenant_id == ctx.tenant_id, Payment.idempotency_key == idem)
    existing = (await db.execute(existing_stmt)).scalar_one_or_none()
    if existing is not None:
        return _ensure_idempotent_match(
            existing, mode=ctx.mode, amount=payload.amount, currency=currency_code, country=country_code
        )

    configs_stmt = select(ProviderConfig).where(
        ProviderConfig.tenant_id == ctx.tenant_id,
        ProviderConfig.mode == ctx.mode,
        ProviderConfig.is_active.is_(True),
    )
    configs = (await db.execute(configs_stmt)).scalars().all()

    candidates: list[PaymentCandidate] = []
    for cfg in configs:
        try:
            creds = container.cipher.decrypt(
                cfg.encrypted_credentials,
                key_version=cfg.key_version,
                tenant_id=ctx.tenant_id,
                provider=cfg.provider,
            )
        except CryptoDecryptionError:
            continue
        candidates.append(
            PaymentCandidate(
                provider=cfg.provider,
                priority=cfg.priority,
                supported_countries=frozenset(str(c).upper() for c in cfg.supported_countries),
                credentials=creds,
            )
        )

    # Libère la transaction `api_key.last_used_at` et le verrou SQL avant l'I/O HTTP PSP
    # et les éventuelles écritures en session séparée d'une extension de routage.
    await db.commit()

    use_case = container.build_initiate_payment_use_case()
    base_url = container.settings.app_base_url.rstrip("/")

    def _build_webhook_url(provider_slug: str) -> str:
        return f"{base_url}/v1/webhooks/inbound/{provider_slug}/{ctx.tenant_id}"

    try:
        outcome = await use_case.execute(
            candidates,
            mode=ctx.mode,
            amount=payload.amount,
            currency=currency_code,
            country=country_code,
            description=payload.description,
            return_url=safe_return_url,
            cancel_url=safe_cancel_url,
            customer={k: v for k, v in payload.customer.model_dump().items() if v is not None},
            idempotency_key=idem,
            webhook_url_builder=_build_webhook_url,
            payment_method=payload.payment_method,
            preferred_provider=payload.preferred_provider,
            tenant_id=ctx.tenant_id,
            auto_finalize_success=False,
        )
    except NoCompatibleProviderError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "NO_PROVIDER_AVAILABLE", "message": str(exc)},
        ) from exc
    except UpstreamProvidersUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "UPSTREAM_PROVIDER_ERROR", "message": str(exc)},
        ) from exc

    stored_metadata = dict(payload.metadata)
    if outcome.provider == "kkiapay" and outcome.result.provider_reference:
        stored_metadata.setdefault("_psp_partner_ref", outcome.result.provider_reference)

    payment = Payment(
        tenant_id=ctx.tenant_id,
        idempotency_key=idem,
        mode=ctx.mode,
        amount=payload.amount,
        currency=currency_code,
        country=country_code,
        payment_method=payload.payment_method.lower() if payload.payment_method else None,
        status=outcome.result.status,
        provider=outcome.provider,
        provider_reference=outcome.result.provider_reference,
        checkout_url=outcome.result.checkout_url,
        failover_history=outcome.failover_history,
        customer_email=payload.customer.email,
        metadata_json=stored_metadata,
    )
    db.add(payment)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        await invoke_finalize_selection(
            container.router_extension,
            outcome.reservation_token,
            succeeded=False,
            selected_provider=None,
            rejected_providers=outcome.rejected_providers,
            succeeded_amount=None,
            tenant_id=ctx.tenant_id,
            mode=ctx.mode,
            currency=currency_code,
            outcome_reason="idempotency_conflict",
        )
        existing = (await db.execute(existing_stmt)).scalar_one_or_none()
        if existing is None:
            raise
        return _ensure_idempotent_match(
            existing, mode=ctx.mode, amount=payload.amount, currency=currency_code, country=country_code
        )
    await invoke_finalize_selection(
        container.router_extension,
        outcome.reservation_token,
        succeeded=True,
        selected_provider=outcome.provider,
        rejected_providers=outcome.rejected_providers,
        succeeded_amount=payload.amount,
        tenant_id=ctx.tenant_id,
        mode=ctx.mode,
        currency=currency_code,
        outcome_reason=outcome.outcome_reason or "payment_initiated",
    )
    await db.refresh(payment)
    return _to_response(payment)


@router.get("/{payment_id}", response_model=PaymentResponse)
async def get_payment(
    payment_id: uuid.UUID,
    sync: bool = Query(default=False),
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> PaymentResponse:
    """@brief Consulte un paiement (strictement isolé au tenant) avec option `?sync=true`."""
    stmt = select(Payment).where(Payment.id == payment_id, Payment.tenant_id == ctx.tenant_id)
    if ctx.mode == "test":
        stmt = stmt.where(Payment.mode == "test")
    payment = (await db.execute(stmt)).scalar_one_or_none()
    if payment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Paiement introuvable."},
        )

    if sync and payment.status == "PENDING" and payment.provider_reference:
        cfg_stmt = select(ProviderConfig).where(
            ProviderConfig.tenant_id == ctx.tenant_id,
            ProviderConfig.provider == payment.provider,
            ProviderConfig.mode == payment.mode,
        )
        cfg = (await db.execute(cfg_stmt)).scalar_one_or_none()
        if cfg is not None:
            try:
                adapter = container.registry.get(payment.provider)
                creds = container.cipher.decrypt(
                    cfg.encrypted_credentials,
                    key_version=cfg.key_version,
                    tenant_id=ctx.tenant_id,
                    provider=payment.provider,
                )
                remote_status = await adapter.get_payment_status(creds, payment.mode, payment.provider_reference)
                updated, changed = await transition_payment_status(
                    db,
                    tenant_id=ctx.tenant_id,
                    payment_id=payment.id,
                    target_status=remote_status,
                )
                if changed and updated is not None:
                    db.add(
                        WebhookDelivery(
                            tenant_id=ctx.tenant_id,
                            payment_id=updated.id,
                            event_type=f"payment.{updated.status.lower()}",
                            payload={"payment_id": str(updated.id), "status": updated.status},
                        )
                    )
                    await db.commit()
                    await db.refresh(updated)
                    payment = updated
            except (ProviderNotFoundError, CryptoDecryptionError):
                pass

    return _to_response(payment)


@router.post("/{payment_id}/refund")
async def refund_payment(
    payment_id: uuid.UUID,
    payload: RefundRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """@brief Déclenche un remboursement sur un paiement `SUCCEEDED` et écrit en Outbox."""
    if not idempotency_key or not idempotency_key.strip() or len(idempotency_key.strip()) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "INVALID_REQUEST",
                "message": "Header Idempotency-Key obligatoire (max 128 caractères).",
            },
        )

    stmt = select(Payment).where(Payment.id == payment_id, Payment.tenant_id == ctx.tenant_id)
    if ctx.mode == "test":
        stmt = stmt.where(Payment.mode == "test")
    payment = (await db.execute(stmt)).scalar_one_or_none()
    if payment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Paiement introuvable."},
        )
    if payment.status != "SUCCEEDED" or not payment.provider_reference:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "INVALID_STATE", "message": "Seul un paiement SUCCEEDED peut être remboursé."},
        )

    cfg_stmt = select(ProviderConfig).where(
        ProviderConfig.tenant_id == ctx.tenant_id,
        ProviderConfig.provider == payment.provider,
        ProviderConfig.mode == payment.mode,
    )
    cfg = (await db.execute(cfg_stmt)).scalar_one_or_none()
    if cfg is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "NO_PROVIDER_AVAILABLE", "message": "Configuration PSP manquante."},
        )

    adapter = container.registry.get(payment.provider)
    creds = container.cipher.decrypt(
        cfg.encrypted_credentials,
        key_version=cfg.key_version,
        tenant_id=ctx.tenant_id,
        provider=payment.provider,
    )
    refund_ok = await adapter.refund_payment(
        creds, payment.mode, payment.provider_reference, amount=payload.amount
    )
    if not refund_ok:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "UPSTREAM_PROVIDER_ERROR", "message": "Remboursement refusé par le PSP."},
        )

    updated, changed = await transition_payment_status(
        db, tenant_id=ctx.tenant_id, payment_id=payment.id, target_status="REFUNDED"
    )
    if changed and updated is not None:
        db.add(
            WebhookDelivery(
                tenant_id=ctx.tenant_id,
                payment_id=updated.id,
                event_type="payment.refunded",
                payload={"payment_id": str(updated.id), "status": "REFUNDED"},
            )
        )
    await db.commit()
    return {
        "id": str(payment.id),
        "status": "REFUNDED",
        "refunded_amount": payload.amount or payment.amount,
    }
