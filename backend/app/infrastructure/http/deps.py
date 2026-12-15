"""@brief Dépendances FastAPI partagées : auth multi-tenant, rate-limit, AuditLog et conteneur."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.config import Settings, get_settings
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.persistence.database import get_db
from app.infrastructure.persistence.models import ApiKey, AuditLog, Tenant
from app.infrastructure.security.auth import constant_time_equals, hash_api_key, hash_ip_address
from app.infrastructure.security.session import verify_admin_session_token


@dataclass(frozen=True)
class AuthenticatedContext:
    """@brief Contexte authentifié dérivé strictement de la clé API ou du jeton de session."""

    tenant_id: uuid.UUID
    api_key_id: uuid.UUID | None
    mode: str
    auth_type: str = "api_key"

    @property
    def actor_id(self) -> str:
        """@brief Identifiant d'acteur normalisé pour l'audit (`api_key:<id>` ou `session:<tenant_id>`)."""
        return f"{self.auth_type}:{self.api_key_id or self.tenant_id}"


def get_container(request: Request) -> RuntimeContainer:
    """@brief Retourne le `RuntimeContainer` attaché à l'application FastAPI."""
    return request.app.state.container  # type: ignore[no-any-return]


async def get_authenticated_context(
    request: Request,
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> AuthenticatedContext:
    """@brief Authentifie une requête API par clé Bearer `ps_live_` / `ps_test_` (SHA-256) + rate-limit."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Clé API Bearer manquante."},
        )

    raw_key = authorization.removeprefix("Bearer ").strip()
    if not raw_key.startswith(("ps_live_", "ps_test_", "ps_sess_")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Format de clé API ou de session invalide."},
        )

    computed_hash = hash_api_key(raw_key)
    container = get_container(request)
    allowed, retry_after = await container.rate_limiter.allow(
        computed_hash, limit=container.settings.rate_limit_requests_per_minute
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
            detail={"code": "RATE_LIMIT_EXCEEDED", "message": "Quota de requêtes dépassé."},
        )

    if raw_key.startswith("ps_sess_"):
        try:
            claims = verify_admin_session_token(raw_key, secret=container.settings.admin_session_secret)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Jeton de session invalide ou expiré."},
            ) from exc
        tenant = (await db.execute(select(Tenant).where(Tenant.id == claims.tenant_id))).scalar_one_or_none()
        if tenant is None or not tenant.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "UNAUTHORIZED", "message": "Accès refusé pour ce workspace."},
            )
        return AuthenticatedContext(tenant_id=tenant.id, api_key_id=None, mode=claims.mode, auth_type="session")

    stmt = (
        select(ApiKey, Tenant)
        .join(Tenant, ApiKey.tenant_id == Tenant.id)
        .where(ApiKey.key_hash == computed_hash, ApiKey.revoked_at.is_(None))
    )
    row = (await db.execute(stmt)).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Clé API invalide ou révoquée."},
        )

    api_key, tenant = row
    if not constant_time_equals(api_key.key_hash, computed_hash) or not tenant.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Accès refusé pour ce workspace."},
        )

    api_key.last_used_at = datetime.now(UTC)
    await db.flush()
    return AuthenticatedContext(tenant_id=tenant.id, api_key_id=api_key.id, mode=api_key.mode)


async def write_audit_log(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID | None,
    actor_id: str,
    action: str,
    resource_id: str | None,
    request: Request | None = None,
    settings: Settings | None = None,
) -> None:
    """@brief Enregistre une entrée immuable dans `audit_logs` avec IP anonymisée."""
    cfg = settings or get_settings()
    client_ip = request.client.host if (request and request.client) else "unknown"
    entry = AuditLog(
        tenant_id=tenant_id,
        actor_id=actor_id,
        action=action,
        resource_id=resource_id,
        ip_hash=hash_ip_address(client_ip, cfg.ip_hash_salt),
    )
    db.add(entry)
    await db.flush()
