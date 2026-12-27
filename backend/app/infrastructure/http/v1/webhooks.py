"""@file webhooks.py
@brief Réception des webhooks PSP (avec/sans tenant_id) et replay Outbox admin.
"""

from __future__ import annotations

import hmac
import uuid
from datetime import UTC, datetime
from typing import Any, cast

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.plugin_loader import ProviderNotFoundError
from app.domain.entities import NormalizedWebhookEvent
from app.domain.ports import BasePaymentProvider, TransactionDetailsVerifierPort
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.deps import AuthenticatedContext, get_authenticated_context, get_container
from app.infrastructure.persistence.database import get_db
from app.infrastructure.persistence.models import Payment, ProviderConfig, WebhookDelivery
from app.infrastructure.persistence.state_machine import transition_payment_status
from app.infrastructure.security.crypto import CryptoDecryptionError

router = APIRouter(tags=["webhooks"])


# @brief Confirme statut, montant, devise et référence partenaire auprès de l'API du PSP.
async def _verify_webhook_against_provider(
    *,
    adapter: BasePaymentProvider,
    provider_slug: str,
    matched_creds: dict[str, str],
    mode: str,
    verified_event: NormalizedWebhookEvent,
    payment: Payment,
) -> str:
    """@brief Effectue la vérification serveur-à-serveur obligatoire pour les PSP exigeants.

    @param adapter Instance du connecteur PSP vérifié.
    @param provider_slug Slug normalisé du prestataire.
    @param matched_creds Identifiants du même mode ayant validé la signature webhook.
    @param mode Environnement strict (`test` ou `live`) issu de `matched_cfg.mode`.
    @param verified_event Événement normalisé issu du corps webhook.
    @param payment Paiement verrouillé en base.
    @return Statut cible vérifié auprès du PSP.
    @throws HTTPException 422 si montant/devise/référence divergent, ou 502 si erreur PSP.
    """
    details_fn = getattr(adapter, "verify_transaction_details", None)
    try:
        if callable(details_fn):
            details = await cast(TransactionDetailsVerifierPort, adapter).verify_transaction_details(
                matched_creds,
                mode,
                verified_event.provider_reference,
            )
            if details.amount is not None and details.amount != payment.amount:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail={
                        "code": "AMOUNT_MISMATCH",
                        "message": "Montant confirmé par le PSP non concordant.",
                    },
                )
            if provider_slug == "kkiapay" and (details.amount is None or details.amount != payment.amount):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail={
                        "code": "AMOUNT_MISMATCH",
                        "message": "Montant KKiaPay absent ou non concordant.",
                    },
                )
            if details.currency is not None and details.currency.strip().upper() != payment.currency.upper():
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail={
                        "code": "CURRENCY_MISMATCH",
                        "message": "Devise confirmée par le PSP non concordante.",
                    },
                )
            if details.merchant_reference is not None:
                meta = payment.metadata_json if isinstance(payment.metadata_json, dict) else {}
                expected_ref = (
                    verified_event.merchant_reference
                    or (str(meta.get("_psp_partner_ref")) if meta.get("_psp_partner_ref") else None)
                    or payment.provider_reference
                )
                if expected_ref and not hmac.compare_digest(
                    details.merchant_reference.encode("utf-8"),
                    expected_ref.encode("utf-8"),
                ):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail={
                            "code": "REFERENCE_MISMATCH",
                            "message": "Référence partenaire PSP non concordante.",
                        },
                    )
            return details.status

        return await adapter.get_payment_status(
            matched_creds,
            mode,
            verified_event.provider_reference,
        )
    except HTTPException:
        raise
    except (ValueError, RuntimeError, httpx.HTTPError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "code": "UPSTREAM_VERIFICATION_ERROR",
                "message": "Impossible de confirmer le statut auprès du prestataire.",
            },
        ) from exc


async def _process_inbound_for_tenant(
    *,
    provider_slug: str,
    tenant_id: uuid.UUID,
    headers: dict[str, str],
    raw_body: bytes,
    container: RuntimeContainer,
    db: AsyncSession,
) -> dict[str, str]:
    """@brief Vérifie la signature cryptographique sur `raw_body` puis écrit paiement + Outbox."""
    try:
        adapter = container.registry.get(provider_slug)
    except ProviderNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Prestataire inconnu."},
        ) from exc

    cfg_stmt = select(ProviderConfig).where(
        ProviderConfig.tenant_id == tenant_id,
        ProviderConfig.provider == provider_slug,
        ProviderConfig.is_active.is_(True),
    )
    configs = (await db.execute(cfg_stmt)).scalars().all()
    if not configs:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Aucune configuration active trouvée."},
        )

    verified_event = None
    matched_cfg: ProviderConfig | None = None
    matched_creds: dict[str, str] = {}
    for cfg in configs:
        try:
            creds = container.cipher.decrypt(
                cfg.encrypted_credentials,
                key_version=cfg.key_version,
                tenant_id=tenant_id,
                provider=provider_slug,
            )
            verified_event = adapter.verify_and_parse_webhook(creds, headers, raw_body)
            matched_cfg = cfg
            matched_creds = creds
            break
        except (CryptoDecryptionError, ValueError):
            continue

    if verified_event is None or matched_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Signature webhook invalide."},
        )

    # Cloisonnement strict : la signature validée ne peut résoudre qu'un paiement du même mode.
    pay_stmt = (
        select(Payment)
        .where(
            Payment.tenant_id == tenant_id,
            Payment.provider == provider_slug,
            Payment.mode == matched_cfg.mode,
            Payment.provider_reference == verified_event.provider_reference,
        )
        .with_for_update()
    )
    payment = (await db.execute(pay_stmt)).scalar_one_or_none()
    resolved_via_merchant_ref = False
    if payment is None and verified_event.merchant_reference:
        # Résolution de secours via référence interne provisoire (ex. widget KKiaPay).
        fallback_stmt = (
            select(Payment)
            .where(
                Payment.tenant_id == tenant_id,
                Payment.provider == provider_slug,
                Payment.mode == matched_cfg.mode,
                Payment.provider_reference == verified_event.merchant_reference,
            )
            .with_for_update()
        )
        payment = (await db.execute(fallback_stmt)).scalar_one_or_none()
        resolved_via_merchant_ref = payment is not None

    if payment is None:
        return {"status": "ignored", "reason": "unknown_reference"}

    target_status = verified_event.new_status
    if adapter.manifest.requires_webhook_verification:
        target_status = await _verify_webhook_against_provider(
            adapter=adapter,
            provider_slug=provider_slug,
            matched_creds=matched_creds,
            mode=matched_cfg.mode,
            verified_event=verified_event,
            payment=payment,
        )

    previous_status = payment.status
    updated, changed = await transition_payment_status(
        db,
        tenant_id=tenant_id,
        payment_id=payment.id,
        target_status=target_status,
        provider_fee=verified_event.provider_fee,
        net_amount=verified_event.net_amount,
    )
    if (
        resolved_via_merchant_ref
        and verified_event.provider_reference
        and previous_status == "PENDING"
        and target_status == "SUCCEEDED"
        and changed
        and updated is not None
    ):
        updated_meta = dict(updated.metadata_json) if isinstance(updated.metadata_json, dict) else {}
        if updated.provider_reference:
            updated_meta.setdefault("_psp_partner_ref", updated.provider_reference)
        updated.metadata_json = updated_meta
        updated.provider_reference = verified_event.provider_reference
        await db.flush()

    if changed and updated is not None:
        outbound_event_type = (
            f"payment.{updated.status.lower()}"
            if adapter.manifest.requires_webhook_verification and verified_event.new_status == "PENDING"
            else verified_event.event_type
        )
        delivery_payload: dict[str, Any] = {
            "event_id": str(uuid.uuid4()),
            "type": outbound_event_type,
            "created_at": datetime.now(UTC).isoformat(),
            "data": {
                "payment_id": str(updated.id),
                "status": updated.status,
                "amount": updated.amount,
                "currency": updated.currency,
                "country": updated.country,
                "provider": updated.provider,
                "provider_reference": updated.provider_reference,
                "provider_fee": updated.provider_fee,
                "net_amount": updated.net_amount,
                "metadata": updated.metadata_json,
            },
        }
        db.add(
            WebhookDelivery(
                tenant_id=tenant_id,
                payment_id=updated.id,
                event_type=outbound_event_type,
                payload=delivery_payload,
            )
        )
    await db.commit()
    return {"status": "ok"}


@router.post("/v1/webhooks/inbound/{provider}/{tenant_id}")
async def receive_tenant_webhook(
    provider: str,
    tenant_id: uuid.UUID,
    request: Request,
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """@brief Route webhook entrante nominative par tenant (`S-03` raw_body vérifié)."""
    raw_body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}
    return await _process_inbound_for_tenant(
        provider_slug=provider.strip().lower(),
        tenant_id=tenant_id,
        headers=headers,
        raw_body=raw_body,
        container=container,
        db=db,
    )


@router.post("/v1/webhooks/inbound/{provider}")
async def receive_global_webhook(
    provider: str,
    request: Request,
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """@brief Route webhook globale pour les PSP n'acceptant qu'une URL unique par application."""
    slug = provider.strip().lower()
    raw_body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}

    cfg_stmt = select(ProviderConfig).where(
        ProviderConfig.provider == slug,
        ProviderConfig.is_active.is_(True),
    )
    active_configs = (await db.execute(cfg_stmt)).scalars().all()
    if not active_configs:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Aucune configuration active trouvée."},
        )

    seen_tenants: set[uuid.UUID] = set()
    for cfg in active_configs:
        if cfg.tenant_id in seen_tenants:
            continue
        seen_tenants.add(cfg.tenant_id)
        try:
            return await _process_inbound_for_tenant(
                provider_slug=slug,
                tenant_id=cfg.tenant_id,
                headers=headers,
                raw_body=raw_body,
                container=container,
                db=db,
            )
        except HTTPException as exc:
            if exc.status_code == status.HTTP_401_UNAUTHORIZED:
                continue
            raise

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"code": "UNAUTHORIZED", "message": "Signature webhook invalide."},
    )


@router.post("/v1/admin/webhooks/{delivery_id}/replay")
async def replay_webhook_delivery(
    delivery_id: uuid.UUID,
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """@brief Ré-enfile manuellement un webhook sortant en échec (`DEAD_LETTER`) pour le tenant."""
    stmt = select(WebhookDelivery).where(
        WebhookDelivery.id == delivery_id, WebhookDelivery.tenant_id == ctx.tenant_id
    )
    if ctx.mode == "test":
        stmt = stmt.join(Payment, WebhookDelivery.payment_id == Payment.id).where(Payment.mode == "test")
    delivery = (await db.execute(stmt)).scalar_one_or_none()
    if delivery is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Webhook introuvable."},
        )

    delivery.status = "QUEUED"
    delivery.next_retry_at = datetime.now(UTC)
    await db.commit()
    return {"status": "queued", "delivery_id": str(delivery.id)}
