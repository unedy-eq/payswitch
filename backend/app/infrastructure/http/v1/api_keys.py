"""@brief Endpoints d'administration des clés API unifiées marchands (`ps_live_` / `ps_test_`)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.deps import (
    AuthenticatedContext,
    get_authenticated_context,
    get_container,
    write_audit_log,
)
from app.infrastructure.persistence.database import get_db
from app.infrastructure.persistence.models import ApiKey
from app.infrastructure.security.auth import generate_api_key

router = APIRouter(prefix="/v1/admin/api-keys", tags=["admin-api-keys"])


class CreateApiKeyRequest(BaseModel):
    """@brief Requête de création d'une nouvelle clé API unifiée."""

    name: str = Field(..., min_length=2, max_length=80)
    mode: Literal["test", "live"] = "test"


class ApiKeyResponse(BaseModel):
    """@brief Vue publique d'une clé API (sans le secret complet)."""

    id: uuid.UUID
    name: str
    mode: str
    key_prefix: str
    last_used_at: datetime | None
    revoked_at: datetime | None


class CreatedApiKeyResponse(ApiKeyResponse):
    """@brief Réponse renvoyée une seule fois à la création contenant `secret_key` en clair."""

    secret_key: str


@router.get("", response_model=list[ApiKeyResponse])
async def list_api_keys(
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    db: AsyncSession = Depends(get_db),
) -> list[ApiKeyResponse]:
    """@brief Liste les clés API du tenant authentifié (préfixe et métadonnées uniquement)."""
    stmt = select(ApiKey).where(ApiKey.tenant_id == ctx.tenant_id)
    if ctx.mode == "test":
        stmt = stmt.where(ApiKey.mode == "test")
    stmt = stmt.order_by(ApiKey.created_at.desc())
    rows = (await db.execute(stmt)).scalars().all()
    return [
        ApiKeyResponse(
            id=row.id,
            name=row.name,
            mode=row.mode,
            key_prefix=row.key_prefix,
            last_used_at=row.last_used_at,
            revoked_at=row.revoked_at,
        )
        for row in rows
    ]


@router.post("", response_model=CreatedApiKeyResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    payload: CreateApiKeyRequest,
    request: Request,
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> CreatedApiKeyResponse:
    """@brief Génère une nouvelle clé API (256 bits d'entropie hybride) et stocke son hash SHA-256."""
    if ctx.mode == "test" and payload.mode == "live":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FORBIDDEN", "message": "Un contexte test ne peut pas créer de clé live."},
        )
    raw_key, key_prefix, key_hash = generate_api_key(payload.mode)
    api_key = ApiKey(
        tenant_id=ctx.tenant_id,
        name=payload.name.strip(),
        mode=payload.mode,
        key_prefix=key_prefix,
        key_hash=key_hash,
    )
    db.add(api_key)
    await db.flush()
    await write_audit_log(
        db,
        tenant_id=ctx.tenant_id,
        actor_id=ctx.actor_id,
        action="api_key.created",
        resource_id=str(api_key.id),
        request=request,
        settings=container.settings,
    )
    await db.commit()
    return CreatedApiKeyResponse(
        id=api_key.id,
        name=api_key.name,
        mode=api_key.mode,
        key_prefix=api_key.key_prefix,
        last_used_at=api_key.last_used_at,
        revoked_at=api_key.revoked_at,
        secret_key=raw_key,
    )


@router.delete("/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> None:
    """@brief Révoque immédiatement une clé API appartenant au tenant authentifié."""
    stmt = select(ApiKey).where(ApiKey.id == key_id, ApiKey.tenant_id == ctx.tenant_id)
    api_key = (await db.execute(stmt)).scalar_one_or_none()
    if api_key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Clé API introuvable."},
        )
    if ctx.mode == "test" and api_key.mode == "live":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FORBIDDEN", "message": "Un contexte test ne peut pas révoquer une clé live."},
        )
    api_key.revoked_at = datetime.now(UTC)
    await write_audit_log(
        db,
        tenant_id=ctx.tenant_id,
        actor_id=ctx.actor_id,
        action="api_key.revoked",
        resource_id=str(api_key.id),
        request=request,
        settings=container.settings,
    )
    await db.commit()
