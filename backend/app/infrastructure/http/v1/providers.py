"""@brief Endpoints d'administration du coffre de clés BYOK par prestataire PSP."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.plugin_loader import ProviderNotFoundError
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.deps import (
    AuthenticatedContext,
    get_authenticated_context,
    get_container,
    write_audit_log,
)
from app.infrastructure.persistence.database import get_db
from app.infrastructure.persistence.models import ProviderConfig
from app.infrastructure.security.crypto import CryptoDecryptionError, mask_secret

router = APIRouter(prefix="/v1/admin/providers", tags=["admin-providers"])


class UpsertProviderRequest(BaseModel):
    """@brief Schéma Pydantic strict pour enregistrer ou mettre à jour des clés BYOK PSP."""

    mode: Literal["test", "live"] = "test"
    credentials: dict[str, str] = Field(..., min_length=1)
    priority: int = Field(default=10, ge=1, le=1000)
    supported_countries: list[str] = Field(default_factory=list)


class ProviderSummaryResponse(BaseModel):
    """@brief Représentation sécurisée d'un prestataire (jamais de clés en clair)."""

    provider: str
    mode: str
    masked_hint: str
    priority: int
    supported_countries: list[str]
    is_active: bool


class ProviderTestResponse(BaseModel):
    """@brief Résultat du ping de validation des clés BYOK auprès du PSP."""

    provider: str
    mode: str
    is_active: bool
    connected: bool


@router.get("", response_model=list[ProviderSummaryResponse])
async def list_providers(
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    db: AsyncSession = Depends(get_db),
) -> list[ProviderSummaryResponse]:
    """@brief Liste les prestataires configurés pour le tenant authentifié (clés masquées)."""
    stmt = select(ProviderConfig).where(ProviderConfig.tenant_id == ctx.tenant_id)
    if ctx.mode == "test":
        stmt = stmt.where(ProviderConfig.mode == "test")
    stmt = stmt.order_by(ProviderConfig.priority.asc(), ProviderConfig.provider.asc())
    rows = (await db.execute(stmt)).scalars().all()
    return [
        ProviderSummaryResponse(
            provider=row.provider,
            mode=row.mode,
            masked_hint=row.masked_hint,
            priority=row.priority,
            supported_countries=list(row.supported_countries),
            is_active=row.is_active,
        )
        for row in rows
    ]


@router.put("/{provider}", response_model=ProviderSummaryResponse, status_code=status.HTTP_200_OK)
async def upsert_provider_config(
    provider: str,
    payload: UpsertProviderRequest,
    request: Request,
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> ProviderSummaryResponse:
    """@brief Chiffre via `SecretCipherPort` (AAD `tenant_id:provider`) et enregistre les clés BYOK."""
    if ctx.mode == "test" and payload.mode == "live":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FORBIDDEN", "message": "Un contexte test ne peut pas modifier un PSP live."},
        )
    slug = provider.strip().lower()
    encrypted_blob, key_version = container.cipher.encrypt(
        payload.credentials,
        tenant_id=ctx.tenant_id,
        provider=slug,
    )
    hint = mask_secret(next(iter(payload.credentials.values())))

    stmt = select(ProviderConfig).where(
        ProviderConfig.tenant_id == ctx.tenant_id,
        ProviderConfig.provider == slug,
        ProviderConfig.mode == payload.mode,
    )
    config = (await db.execute(stmt)).scalar_one_or_none()
    if config is None:
        config = ProviderConfig(
            tenant_id=ctx.tenant_id,
            provider=slug,
            mode=payload.mode,
            encrypted_credentials=encrypted_blob,
            key_version=key_version,
            masked_hint=hint,
            priority=payload.priority,
            supported_countries=[c.upper() for c in payload.supported_countries],
            is_active=False,
        )
        db.add(config)
    else:
        config.encrypted_credentials = encrypted_blob
        config.key_version = key_version
        config.masked_hint = hint
        config.priority = payload.priority
        config.supported_countries = [c.upper() for c in payload.supported_countries]

    await db.flush()
    await write_audit_log(
        db,
        tenant_id=ctx.tenant_id,
        actor_id=ctx.actor_id,
        action="provider.key_updated",
        resource_id=f"{slug}:{payload.mode}",
        request=request,
        settings=container.settings,
    )
    await db.commit()
    return ProviderSummaryResponse(
        provider=config.provider,
        mode=config.mode,
        masked_hint=config.masked_hint,
        priority=config.priority,
        supported_countries=list(config.supported_countries),
        is_active=config.is_active,
    )


@router.post("/{provider}/test", response_model=ProviderTestResponse)
async def test_provider_connection(
    provider: str,
    mode: Literal["test", "live"] = "test",
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> ProviderTestResponse:
    """@brief Déchiffre les clés BYOK et teste la connexion réelle auprès du PSP avant activation."""
    if ctx.mode == "test" and mode == "live":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FORBIDDEN", "message": "Un contexte test ne peut pas tester un PSP live."},
        )
    slug = provider.strip().lower()
    stmt = select(ProviderConfig).where(
        ProviderConfig.tenant_id == ctx.tenant_id,
        ProviderConfig.provider == slug,
        ProviderConfig.mode == mode,
    )
    config = (await db.execute(stmt)).scalar_one_or_none()
    if config is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Configuration prestataire introuvable."},
        )

    try:
        adapter = container.registry.get(slug)
        creds = container.cipher.decrypt(
            config.encrypted_credentials,
            key_version=config.key_version,
            tenant_id=ctx.tenant_id,
            provider=slug,
        )
        connected = await adapter.test_connection(creds, mode)
    except (ProviderNotFoundError, CryptoDecryptionError):
        connected = False

    config.is_active = connected
    config.last_health_check_at = datetime.now(UTC)
    await db.commit()
    return ProviderTestResponse(
        provider=slug,
        mode=mode,
        is_active=config.is_active,
        connected=connected,
    )
