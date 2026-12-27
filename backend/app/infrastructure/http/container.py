"""@file container.py
@brief Conteneur d'injection de dépendances du cœur PaySwitch (Solo, HA et extensions Pro).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from app.application.initiate_payment import DefaultRouterExtension, InitiatePaymentUseCase
from app.application.plugin_loader import ProviderRegistry
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.domain.ports import (
    CircuitStateStorePort,
    RateLimiterPort,
    RouterExtensionPort,
    SecretCipherPort,
    TokenCachePort,
)
from app.infrastructure.config import Settings, get_settings
from app.infrastructure.resilience.http_pool import create_shared_http_client
from app.infrastructure.resilience.stores import InMemoryCircuitStore, InMemoryTokenCache
from app.infrastructure.security.checkout_token import create_checkout_token
from app.infrastructure.security.crypto import AesGcmSecretCipher
from app.infrastructure.security.rate_limit import InMemoryRateLimiter


@dataclass
class RuntimeContainer:
    """@brief Regroupe les ports techniques injectés dans l'API et les connecteurs PSP."""

    settings: Settings
    http_client: httpx.AsyncClient
    registry: ProviderRegistry
    cipher: SecretCipherPort
    circuit_store: CircuitStateStorePort
    token_cache: TokenCachePort
    rate_limiter: RateLimiterPort
    circuit_breaker: CircuitBreaker
    bulkhead: ProviderBulkhead
    router_extension: RouterExtensionPort = field(default_factory=DefaultRouterExtension)

    def build_initiate_payment_use_case(self) -> InitiatePaymentUseCase:
        """@brief Construit le cas d'usage d'initiation de paiement avec résilience active."""
        return InitiatePaymentUseCase(
            registry=self.registry,
            circuit_breaker=self.circuit_breaker,
            bulkhead=self.bulkhead,
            router_extension=self.router_extension,
        )


def build_default_container(
    *,
    settings: Settings | None = None,
    connectors_dir: Path | None = None,
) -> RuntimeContainer:
    """@brief Assemble le conteneur par défaut (Mode Solo autonome sans dépendance externe)."""
    cfg = settings or get_settings()
    http_client = create_shared_http_client()
    token_cache = InMemoryTokenCache()
    circuit_store = InMemoryCircuitStore()
    rate_limiter = InMemoryRateLimiter()
    registry = ProviderRegistry()

    strict_https = cfg.app_env in {"production", "staging"}
    base_url = cfg.app_base_url.rstrip("/")

    def _build_kkiapay_checkout_url(
        *,
        tenant_id: uuid.UUID,
        partner_ref: str,
        amount: int,
        currency: str,
        sandbox: bool,
        return_url: str,
        cancel_url: str | None,
    ) -> str:
        """@brief Construit l'URL signée du checkout hébergé KKiaPay pour un paiement donné.

        @param tenant_id Identifiant UUID du tenant propriétaire.
        @param partner_ref Référence interne provisoire du paiement KKiaPay.
        @param amount Montant entier en plus petite unité monétaire.
        @param currency Code devise ISO 4217.
        @param sandbox Indique l'utilisation de l'environnement sandbox KKiaPay.
        @param return_url URL de retour marchande validée.
        @param cancel_url URL d'annulation optionnelle validée.
        @return URL complète `/v1/checkout/kkiapay/{token}`.
        """
        token = create_checkout_token(
            tenant_id=tenant_id,
            partner_ref=partner_ref,
            amount=amount,
            currency=currency,
            sandbox=sandbox,
            return_url=return_url,
            cancel_url=cancel_url,
            secret=cfg.admin_session_secret,
            require_https=strict_https,
        )
        return f"{base_url}/v1/checkout/kkiapay/{token}"

    target_dir = connectors_dir or (Path(__file__).resolve().parents[2] / "connectors")
    registry.discover_from_directory(
        target_dir,
        dependencies={
            "http_client": http_client,
            "token_cache": token_cache,
            "checkout_url_builder": _build_kkiapay_checkout_url,
        },
    )

    return RuntimeContainer(
        settings=cfg,
        http_client=http_client,
        registry=registry,
        cipher=AesGcmSecretCipher(settings=cfg),
        circuit_store=circuit_store,
        token_cache=token_cache,
        rate_limiter=rate_limiter,
        circuit_breaker=CircuitBreaker(
            circuit_store,
            failure_threshold=cfg.circuit_failure_threshold,
            recovery_timeout_seconds=cfg.circuit_recovery_seconds,
        ),
        bulkhead=ProviderBulkhead(max_concurrent_per_provider=cfg.bulkhead_max_concurrent),
    )
