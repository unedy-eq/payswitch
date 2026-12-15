"""@brief Réception des webhooks PSP (avec/sans tenant_id) et replay Outbox admin."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.plugin_loader import ProviderNotFoundError
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.deps import AuthenticatedContext, get_authenticated_context, get_container
from app.infrastructure.persistence.database import get_db
from app.infrastructure.persistence.models import Payment, ProviderConfig, WebhookDelivery
from app.infrastructure.persistence.state_machine import transition_payment_status
from app.infrastructure.security.crypto import CryptoDecryptionError

router = APIRouter(tags=["webhooks"])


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
    for cfg in configs:
        try:
            creds = container.cipher.decrypt(
                cfg.encrypted_credentials,
                key_version=cfg.key_version,
                tenant_id=tenant_id,
                provider=provider_slug,
            )
            verified_event = adapter.verify_and_parse_webhook(creds, headers, raw_body)
            break
        except (CryptoDecryptionError, ValueError):
            continue

    if verified_event is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Signature webhook invalide."},
        )

    pay_stmt = select(Payment).where(
        Payment.tenant_id == tenant_id,
        Payment.provider == provider_slug,
        Payment.provider_reference == verified_event.provider_reference,
    )
    payment = (await db.execute(pay_stmt)).scalar_one_or_none()
    if payment is None:
        return {"status": "ignored", "reason": "unknown_reference"}

    updated, changed = await transition_payment_status(
        db,
        tenant_id=tenant_id,
        payment_id=payment.id,
        target_status=verified_event.new_status,
        provider_fee=verified_event.provider_fee,
        net_amount=verified_event.net_amount,
    )
    if changed and updated is not None:
        delivery_payload: dict[str, Any] = {
            "event_id": str(uuid.uuid4()),
            "type": verified_event.event_type,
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
                event_type=verified_event.event_type,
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
