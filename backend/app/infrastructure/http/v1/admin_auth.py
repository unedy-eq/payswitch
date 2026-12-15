"""@brief Endpoints Admin : échange de session HMAC-SHA256, profil courant et routage atomique."""

from __future__ import annotations

import uuid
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
from app.infrastructure.persistence.models import ProviderConfig
from app.infrastructure.security.session import create_admin_session_token

router = APIRouter(prefix="/v1/admin", tags=["admin-auth-routing"])

_DEFAULT_SESSION_TTL_SECONDS = 3600
_BEARER_SCHEME: Literal["bearer"] = "bearer"


class AdminSessionResponse(BaseModel):
    """@brief Réponse d'émission d'un jeton de session Admin signé HMAC-SHA256."""

    access_token: str
    token_type: Literal["bearer"]
    expires_in: int
    tenant_id: uuid.UUID
    mode: str


class AdminMeResponse(BaseModel):
    """@brief Profil du contexte Admin actuellement authentifié."""

    tenant_id: uuid.UUID
    mode: str
    auth_type: str


class RoutingOrderItem(BaseModel):
    """@brief Rang de priorité assigné à un prestataire PSP dans la cascade de routage."""

    provider: str = Field(..., min_length=1, max_length=30)
    priority: int = Field(..., ge=1, le=1000)


class UpdateRoutingOrderRequest(BaseModel):
    """@brief Requête de réordonnancement atomique des priorités PSP pour un mode donné."""

    mode: Literal["test", "live"] = "live"
    order: list[RoutingOrderItem] = Field(..., min_length=1, max_length=50)


class RoutingOrderResponse(BaseModel):
    """@brief Ordre final des prestataires persisté pour un mode, trié par priorité croissante."""

    mode: str
    items: list[RoutingOrderItem]


@router.post("/auth/session", response_model=AdminSessionResponse, status_code=status.HTTP_200_OK)
async def create_admin_session(
    request: Request, ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container), db: AsyncSession = Depends(get_db),
) -> AdminSessionResponse:
    """@brief Échange une clé API Bearer valide contre un jeton de session `ps_sess_` temporaire.

    @param request Requête HTTP entrante pour journalisation IP anonymisée.
    @param ctx Contexte authentifié issu strictement de la clé API Bearer.
    @param container Conteneur d'injection fournissant `admin_session_secret`.
    @param db Session asynchrone SQLAlchemy.
    @return Jeton de session signé, durée de validité et métadonnées de workspace.
    @throws HTTPException 403 si l'appelant utilise déjà une session au lieu d'une clé API.
    """
    if ctx.auth_type != "api_key":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FORBIDDEN", "message": "Une clé API Bearer est requise pour ouvrir une session."},
        )

    token = create_admin_session_token(
        tenant_id=ctx.tenant_id,
        mode=ctx.mode,
        secret=container.settings.admin_session_secret,
        ttl_seconds=_DEFAULT_SESSION_TTL_SECONDS,
    )
    await write_audit_log(
        db,
        tenant_id=ctx.tenant_id,
        actor_id=ctx.actor_id,
        action="admin.session.created",
        resource_id=f"session:{ctx.mode}",
        request=request,
        settings=container.settings,
    )
    await db.commit()
    return AdminSessionResponse(
        access_token=token,
        token_type=_BEARER_SCHEME,
        expires_in=_DEFAULT_SESSION_TTL_SECONDS,
        tenant_id=ctx.tenant_id,
        mode=ctx.mode,
    )


@router.get("/auth/me", response_model=AdminMeResponse)
async def get_admin_me(
    ctx: AuthenticatedContext = Depends(get_authenticated_context),
) -> AdminMeResponse:
    """@brief Retourne l'identité du workspace et le type d'authentification courants.

    @param ctx Contexte authentifié par jeton de session `ps_sess_` ou clé API.
    @return Identifiant `tenant_id`, environnement `mode` et `auth_type`.
    """
    return AdminMeResponse(tenant_id=ctx.tenant_id, mode=ctx.mode, auth_type=ctx.auth_type)


@router.patch("/routing/order", response_model=RoutingOrderResponse)
async def update_routing_order(
    payload: UpdateRoutingOrderRequest, request: Request,
    ctx: AuthenticatedContext = Depends(get_authenticated_context), db: AsyncSession = Depends(get_db),
) -> RoutingOrderResponse:
    """@brief Met à jour atomiquement l'ordre de priorité des PSP d'un tenant et écrit l'AuditLog.

    @param payload Mode cible et liste ordonnée `{provider, priority}` sans doublons.
    @param request Requête HTTP entrante pour journalisation IP anonymisée et accès au conteneur.
    @param ctx Contexte authentifié portant `tenant_id` et `mode`.
    @param db Session asynchrone SQLAlchemy.
    @return Ordre persisté trié par `priority ASC`.
    @throws HTTPException 403 si un contexte `test` tente de modifier le routage `live` (M-01).
    @throws HTTPException 400 si un prestataire ou une priorité est dupliqué.
    @throws HTTPException 404 si un prestataire est inconnu ou appartient à un autre tenant (S-01).
    """
    container = get_container(request)
    if ctx.mode == "test" and payload.mode == "live":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FORBIDDEN", "message": "Un contexte test ne peut pas modifier le routage live."},
        )

    normalized_items: list[tuple[str, int]] = []
    seen_providers: set[str] = set()
    seen_priorities: set[int] = set()
    for item in payload.order:
        slug = item.provider.strip().lower()
        if not slug or slug in seen_providers or item.priority in seen_priorities:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "code": "INVALID_REQUEST",
                    "message": "Doublon de prestataire ou de priorité interdit dans l'ordre de routage.",
                },
            )
        seen_providers.add(slug)
        seen_priorities.add(item.priority)
        normalized_items.append((slug, item.priority))

    stmt = select(ProviderConfig).where(
        ProviderConfig.tenant_id == ctx.tenant_id,
        ProviderConfig.mode == payload.mode,
    )
    configs = (await db.execute(stmt)).scalars().all()
    configs_by_provider = {cfg.provider: cfg for cfg in configs}

    missing = [slug for slug, _ in normalized_items if slug not in configs_by_provider]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Prestataire introuvable pour ce workspace et ce mode."},
        )

    for slug, priority in normalized_items:
        configs_by_provider[slug].priority = priority

    await write_audit_log(
        db,
        tenant_id=ctx.tenant_id,
        actor_id=ctx.actor_id,
        action="routing.order.updated",
        resource_id=f"routing:{payload.mode}",
        request=request,
        settings=container.settings,
    )
    await db.commit()

    ordered_configs = sorted(configs, key=lambda cfg: (cfg.priority, cfg.provider))
    return RoutingOrderResponse(
        mode=payload.mode,
        items=[RoutingOrderItem(provider=cfg.provider, priority=cfg.priority) for cfg in ordered_configs],
    )
