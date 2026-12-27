"""@file main.py
@brief Usine FastAPI PaySwitch : cycle de vie Zéro-Pause, Outbox Solo et extensions Pro.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.application.dispatch_outbox import OutboxDispatcher
from app.application.plugin_loader import load_external_app_extensions
from app.application.poll_pending_payments import PendingPaymentPoller
from app.infrastructure.config import Settings, get_settings
from app.infrastructure.http.container import RuntimeContainer, build_default_container
from app.infrastructure.http.v1 import (
    admin,
    admin_auth,
    api_keys,
    catalog,
    checkout,
    health,
    payments,
    providers,
    webhooks,
)
from app.infrastructure.persistence.database import get_session_factory
from app.infrastructure.persistence.models import Tenant
from app.infrastructure.persistence.outbox_repository import SqlAlchemyOutboxRepository
from app.infrastructure.security.auth import compute_webhook_signature, validate_outbound_webhook_url
from app.infrastructure.security.entropy import DrandEntropySource, get_entropy_pool
from app.infrastructure.security.logging_filter import SensitiveDataFilter

logger = logging.getLogger(__name__)
_POLLING_LOOP_INTERVAL_SECONDS = 5.0


def create_app(
    *,
    container: RuntimeContainer | None = None,
    settings: Settings | None = None,
    enable_background_workers: bool = True,
) -> FastAPI:
    """@brief Construit et configure l'instance FastAPI PaySwitch hexagonale.

    @param container Conteneur d'injection optionnel (pratique en tests ou mode HA).
    @param settings Configuration optionnelle.
    @param enable_background_workers Active le collecteur drand et la boucle Outbox Solo.
    @return Application `FastAPI` prête à servir.
    """
    cfg = settings or get_settings()
    runtime = container or build_default_container(settings=cfg)

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        stop_event = asyncio.Event()
        tasks: list[asyncio.Task[None]] = []
        pool = get_entropy_pool()

        if enable_background_workers and cfg.entropy_external_enabled:
            pool.register_source(DrandEntropySource(cfg.entropy_drand_url))

            async def _entropy_loop() -> None:
                while not stop_event.is_set():
                    await pool.refresh_external_sources()
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=float(cfg.entropy_refresh_seconds))
                    except TimeoutError:
                        continue

            tasks.append(asyncio.create_task(_entropy_loop()))

        if enable_background_workers and cfg.deployment_mode == "solo":
            session_factory = get_session_factory()
            repo = SqlAlchemyOutboxRepository(session_factory)
            dispatcher = OutboxDispatcher(
                repository=repo,
                http_client=runtime.http_client,
                signature_fn=compute_webhook_signature,
                url_validator_fn=validate_outbound_webhook_url,
            )
            poller = PendingPaymentPoller(
                session_factory=session_factory,
                registry=runtime.registry,
                cipher=runtime.cipher,
            )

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

            async def _outbox_loop() -> None:
                while not stop_event.is_set():
                    await dispatcher.process_batch(target_resolver=_resolve_target)
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=float(cfg.outbox_poll_interval_seconds))
                    except TimeoutError:
                        continue

            async def _polling_loop() -> None:
                while not stop_event.is_set():
                    try:
                        await poller.poll_due_payments()
                    except Exception as exc:
                        logger.warning("Erreur dans la boucle de polling PSP (%s).", type(exc).__name__)
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=_POLLING_LOOP_INTERVAL_SECONDS)
                    except TimeoutError:
                        continue

            tasks.append(asyncio.create_task(_outbox_loop()))
            tasks.append(asyncio.create_task(_polling_loop()))

        yield

        stop_event.set()
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        await runtime.http_client.aclose()

    app = FastAPI(
        title="PaySwitch Core API",
        version="0.2.0",
        docs_url="/docs" if cfg.app_debug else None,
        redoc_url=None,
        lifespan=_lifespan,
    )
    app.state.container = runtime
    app.state.session_factory = get_session_factory()
    logging.getLogger().addFilter(SensitiveDataFilter())

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[cfg.dashboard_url],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
    )

    @app.middleware("http")
    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """@brief Injecte les en-têtes HTTP de sécurité (`S-07`) et alimente le ChaosPool."""
        get_entropy_pool().feed(request.url.path.encode("utf-8"))
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        )
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        response.headers["Cache-Control"] = "no-store"
        if cfg.app_env == "production":
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        return response

    app.include_router(health.router)
    app.include_router(catalog.router)
    app.include_router(providers.router)
    app.include_router(api_keys.router)
    app.include_router(payments.router)
    app.include_router(webhooks.router)
    app.include_router(checkout.router)
    app.include_router(admin.router)
    app.include_router(admin_auth.router)

    # Montage automatique des extensions privées externes (ex. payswitch-cloud) si installées
    load_external_app_extensions(app)
    return app
