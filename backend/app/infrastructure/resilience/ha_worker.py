"""@brief Worker ARQ pour le profil Haute Disponibilité (HA) PaySwitch (Outbox & polling PSP)."""

from __future__ import annotations

import logging
import os
import uuid
from typing import Any

from arq import cron
from arq.connections import RedisSettings
from sqlalchemy import select

from app.application.dispatch_outbox import OutboxDispatcher
from app.application.poll_pending_payments import PendingPaymentPoller
from app.infrastructure.config import get_settings
from app.infrastructure.http.container import RuntimeContainer, build_default_container
from app.infrastructure.persistence.database import get_session_factory
from app.infrastructure.persistence.models import Tenant
from app.infrastructure.persistence.outbox_repository import SqlAlchemyOutboxRepository
from app.infrastructure.security.auth import compute_webhook_signature, validate_outbound_webhook_url
from app.infrastructure.security.logging_filter import SensitiveDataFilter

logger = logging.getLogger(__name__)


async def on_startup(ctx: dict[str, Any]) -> None:
    """@brief Initialise le conteneur applicatif, le dispatcher Outbox et le poller PSP.

    @param ctx Contexte partagé du worker ARQ.
    """
    logging.getLogger().addFilter(SensitiveDataFilter())
    cfg = get_settings()
    runtime = build_default_container(settings=cfg)
    session_factory = get_session_factory()

    ctx["settings"] = cfg
    ctx["container"] = runtime
    ctx["session_factory"] = session_factory
    ctx["dispatcher"] = OutboxDispatcher(
        repository=SqlAlchemyOutboxRepository(session_factory),
        http_client=runtime.http_client,
        signature_fn=compute_webhook_signature,
        url_validator_fn=validate_outbound_webhook_url,
    )
    ctx["poller"] = PendingPaymentPoller(
        session_factory=session_factory,
        registry=runtime.registry,
        cipher=runtime.cipher,
    )


async def on_shutdown(ctx: dict[str, Any]) -> None:
    """@brief Ferme proprement le pool HTTP mutualisé à l'arrêt du worker ARQ.

    @param ctx Contexte partagé du worker ARQ.
    """
    runtime: RuntimeContainer | None = ctx.get("container")
    if runtime is not None:
        await runtime.http_client.aclose()


async def dispatch_outbox_batch(ctx: dict[str, Any]) -> int:
    """@brief Traite un lot de livraisons Outbox arrivées à échéance.

    @param ctx Contexte partagé du worker ARQ.
    @return Nombre de tâches Outbox traitées.
    """
    cfg = ctx["settings"]
    runtime: RuntimeContainer = ctx["container"]
    session_factory = ctx["session_factory"]
    dispatcher: OutboxDispatcher = ctx["dispatcher"]

    async def _resolve_target(tenant_id: uuid.UUID) -> tuple[str, str] | None:
        async with session_factory() as db:
            tenant = (await db.execute(select(Tenant).where(Tenant.id == tenant_id))).scalar_one_or_none()
            if tenant is None or not tenant.webhook_url or not tenant.webhook_secret_enc:
                return None
            creds = runtime.cipher.decrypt(
                tenant.webhook_secret_enc,
                key_version=cfg.master_key_version,
                tenant_id=tenant.id,
                provider="webhook_outbound",
            )
            return tenant.webhook_url, creds.get("secret", "")

    return await dispatcher.process_batch(target_resolver=_resolve_target)


async def poll_pending_payments(ctx: dict[str, Any]) -> int:
    """@brief Interroge les PSP en fallback polling pour les paiements en attente.

    @param ctx Contexte partagé du worker ARQ.
    @return Nombre de paiements mis à jour.
    """
    poller: PendingPaymentPoller = ctx["poller"]
    try:
        return await poller.poll_due_payments()
    except Exception as exc:
        logger.warning("Erreur dans la tâche HA de polling PSP (%s).", type(exc).__name__)
        return 0


class WorkerSettings:
    """@brief Configuration ARQ du worker HA (`python -m arq ...ha_worker.WorkerSettings`)."""

    redis_settings: RedisSettings = RedisSettings.from_dsn(
        os.getenv("REDIS_URL", "redis://redis:6379/0")
    )
    on_startup = staticmethod(on_startup)
    on_shutdown = staticmethod(on_shutdown)
    cron_jobs = [
        cron(dispatch_outbox_batch, second=set(range(0, 60, 5))),
        cron(poll_pending_payments, second=set(range(0, 60, 10))),
    ]
