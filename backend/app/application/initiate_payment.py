"""@file initiate_payment.py
@brief Cas d'usage d'initiation de paiement : routage multi-critères, Circuit Breaker et Bulkhead.
"""

from __future__ import annotations

import inspect
import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, cast

from app.application.plugin_loader import ProviderNotFoundError, ProviderRegistry
from app.domain.circuit_breaker import BulkheadFullError, CircuitBreaker, ProviderBulkhead
from app.domain.entities import (
    PaymentCandidate,
    ProviderManifest,
    ProviderPaymentResult,
    ProviderQuotaExceededError,
    RoutingContext,
)
from app.domain.ports import ContextualRouterExtensionPort, RouterExtensionPort

logger = logging.getLogger(__name__)

__all__ = [
    "DefaultRouterExtension",
    "InitiatePaymentUseCase",
    "InitiationOutcome",
    "NoCompatibleProviderError",
    "ProviderQuotaExceededError",
    "UpstreamProvidersUnavailableError",
    "invoke_finalize_selection",
    "is_manifest_compatible",
]


class NoCompatibleProviderError(RuntimeError):
    """@brief Levée (HTTP 422) lorsqu'aucun prestataire actif ne couvre le paiement."""


class UpstreamProvidersUnavailableError(RuntimeError):
    """@brief Levée (HTTP 502) lorsque tous les prestataires compatibles ont échoué ou sont ouverts."""


def is_manifest_compatible(
    manifest: ProviderManifest,
    *,
    country: str,
    currency: str,
    payment_method: str | None,
    override_countries: frozenset[str] = frozenset(),
) -> bool:
    """@brief Vérifie si un connecteur supporte `(country, currency, payment_method)`.

    @param manifest Métadonnées déclaratives du connecteur.
    @param country Code pays ISO 3166-1 alpha-2.
    @param currency Code devise ISO 4217.
    @param payment_method Moyen de paiement optionnel.
    @param override_countries Surcharge éventuelle de pays configurée par le marchand.
    @return `True` si le prestataire est éligible.
    """
    c_code = country.upper()
    curr_code = currency.upper()
    allowed_countries = override_countries if override_countries else manifest.countries
    country_ok = "*" in allowed_countries or c_code in allowed_countries
    currency_ok = curr_code in manifest.currencies
    method_ok = payment_method is None or payment_method.lower() in manifest.methods
    return country_ok and currency_ok and method_ok


class DefaultRouterExtension:
    """@brief Stratégie de routage OSS par priorité statique configurée par le marchand."""

    async def rank_candidates(
        self,
        candidates: Sequence[PaymentCandidate],
        *,
        country: str,
        currency: str,
        payment_method: str | None,
    ) -> list[PaymentCandidate]:
        """@brief Trie les candidats compatibles par priorité croissante puis nom de prestataire."""
        return sorted(candidates, key=lambda item: (item.priority, item.provider))


@dataclass(frozen=True)
class InitiationOutcome:
    """@brief Résultat de l'orchestration incluant le prestataire retenu et la trace de bascule."""

    provider: str
    result: ProviderPaymentResult
    failover_used: bool
    failover_history: list[dict[str, Any]] = field(default_factory=list)
    reservation_token: str | None = None
    rejected_providers: tuple[tuple[str, int, str | None], ...] = ()
    outcome_reason: str | None = None


# @brief Appelle finalize_selection en ne transmettant que les arguments acceptés par sa signature.
async def invoke_finalize_selection(
    router: Any,
    reservation_token: str | None,
    *,
    succeeded: bool,
    selected_provider: str | None,
    rejected_providers: Sequence[tuple[str, int, str | None]] = (),
    succeeded_amount: int | None = None,
    tenant_id: uuid.UUID | None = None,
    mode: str | None = None,
    currency: str | None = None,
    outcome_reason: str | None = None,
) -> None:
    """@brief Appelle `finalize_selection` avec rétro-compatibilité pour routeurs à 3 arguments.

    @param router Extension de routage cible (`RouterExtensionPort` ou `ContextualRouterExtensionPort`).
    @param reservation_token Jeton de réservation issu de `select_candidates`.
    @param succeeded Indique si l'initiation complète a abouti.
    @param selected_provider Slug du prestataire finalement retenu.
    @param rejected_providers Séquence `(slug, montant, code)` des PSP rejetés pour quota.
    @param succeeded_amount Montant du paiement confirmé en cas de succès.
    @param tenant_id Identifiant UUID du tenant.
    @param mode Environnement d'exécution (`test` ou `live`).
    @param currency Code devise ISO 4217.
    @param outcome_reason Raison normalisée de l'issue du routage.
    """
    finalize_fn = getattr(router, "finalize_selection", None)
    if not callable(finalize_fn):
        return

    optional_kwargs: dict[str, Any] = {
        "rejected_providers": list(rejected_providers),
        "succeeded_amount": succeeded_amount,
        "tenant_id": tenant_id,
        "mode": mode,
        "currency": currency,
        "outcome_reason": outcome_reason,
    }
    sig = inspect.signature(finalize_fn)
    accepts_var_kw = any(
        param.kind == inspect.Parameter.VAR_KEYWORD
        for param in sig.parameters.values()
    )
    extra_kwargs = (
        optional_kwargs
        if accepts_var_kw
        else {k: v for k, v in optional_kwargs.items() if k in sig.parameters}
    )
    await finalize_fn(
        reservation_token,
        succeeded=succeeded,
        selected_provider=selected_provider,
        **extra_kwargs,
    )


class InitiatePaymentUseCase:
    """@brief Orchestre la sélection du PSP et exécute l'appel avec bascule zéro-pause."""

    def __init__(
        self,
        *,
        registry: ProviderRegistry,
        circuit_breaker: CircuitBreaker,
        bulkhead: ProviderBulkhead,
        router_extension: RouterExtensionPort | None = None,
    ) -> None:
        """@brief Injecte les dépendances hexagonales du cas d'usage de paiement."""
        self._registry = registry
        self._circuit_breaker = circuit_breaker
        self._bulkhead = bulkhead
        self._router = router_extension or DefaultRouterExtension()

    async def execute(
        self,
        candidates: Sequence[PaymentCandidate],
        *,
        mode: str,
        amount: int,
        currency: str,
        country: str,
        description: str,
        return_url: str,
        cancel_url: str | None,
        customer: dict[str, str],
        idempotency_key: str,
        webhook_url_builder: Any,
        payment_method: str | None = None,
        preferred_provider: str | None = None,
        tenant_id: uuid.UUID | None = None,
        auto_finalize_success: bool = True,
    ) -> InitiationOutcome:
        """@brief Sélectionne le meilleur PSP sain et bascule en < 10 ms si un circuit est ouvert.

        @param candidates Candidats PSP configurés et actifs pour le tenant.
        @param mode Environnement d'exécution (`test` ou `live`).
        @param amount Montant entier en plus petite unité monétaire.
        @param currency Code devise ISO 4217.
        @param country Code pays ISO 3166-1 alpha-2.
        @param description Libellé de la transaction.
        @param return_url URL de redirection en cas de succès.
        @param cancel_url URL de redirection en cas d'annulation.
        @param customer Coordonnées minimales du client.
        @param idempotency_key Clé d'idempotence unique.
        @param webhook_url_builder Fonction générant l'URL de webhook entrante par slug PSP.
        @param payment_method Moyen de paiement demandé optionnel.
        @param preferred_provider Prestataire prioritaire explicitement demandé optionnel.
        @param tenant_id Identifiant UUID du tenant pour le routage contextuel.
        @param auto_finalize_success Finalise la réservation dès le succès si `True`.
        @return Résultat `InitiationOutcome` normalisé avec trace de bascule éventuelle.
        @throws NoCompatibleProviderError Si aucun PSP actif ne couvre le couple demandé.
        @throws UpstreamProvidersUnavailableError Si tous les PSP éligibles échouent.
        """
        compatible: list[PaymentCandidate] = []
        for candidate in candidates:
            try:
                adapter = self._registry.get(candidate.provider)
            except ProviderNotFoundError:
                continue
            if is_manifest_compatible(
                adapter.manifest,
                country=country,
                currency=currency,
                payment_method=payment_method,
                override_countries=candidate.supported_countries,
            ):
                compatible.append(candidate)

        if not compatible:
            raise NoCompatibleProviderError(
                f"Aucun prestataire actif ne couvre {country.upper()}/{currency.upper()}."
            )

        history: list[dict[str, Any]] = []
        reservation_token: str | None = None
        select_fn = getattr(self._router, "select_candidates", None)
        if callable(select_fn):
            context = RoutingContext(
                tenant_id=tenant_id,
                mode=mode,
                amount=amount,
                currency=currency.upper(),
                country=country.upper(),
                payment_method=payment_method,
                preferred_provider=preferred_provider,
            )
            decision = await cast(ContextualRouterExtensionPort, self._router).select_candidates(
                compatible,
                context=context,
            )
            ranked = list(decision.ranked)
            history.extend(decision.preflight_history)
            reservation_token = decision.reservation_token
        else:
            ranked = await self._router.rank_candidates(
                compatible,
                country=country.upper(),
                currency=currency.upper(),
                payment_method=payment_method,
            )
            if preferred_provider:
                pref = preferred_provider.strip().lower()
                ranked = sorted(ranked, key=lambda c: 0 if c.provider == pref else 1)

        succeeded = False
        selected_provider: str | None = None
        rejected_providers: list[tuple[str, int, str | None]] = []
        outcome_reason: str | None = None
        try:
            for index, candidate in enumerate(ranked):
                slug = candidate.provider
                if not await self._circuit_breaker.allow_request(slug):
                    history.append({"provider": slug, "reason": "circuit_open"})
                    outcome_reason = "circuit_open"
                    continue

                adapter = self._registry.get(slug)
                try:
                    async with self._bulkhead.acquire(slug):
                        result = await adapter.create_payment(
                            candidate.credentials,
                            mode,
                            amount=amount,
                            currency=currency.upper(),
                            country=country.upper(),
                            description=description,
                            return_url=return_url,
                            cancel_url=cancel_url,
                            customer=customer,
                            idempotency_key=idempotency_key,
                            webhook_url=webhook_url_builder(slug),
                            payment_method=payment_method,
                        )
                    await self._circuit_breaker.record_success(slug)
                    succeeded = True
                    selected_provider = slug
                    if rejected_providers:
                        outcome_reason = "provider_quota_failover"
                    elif index > 0 or len(history) > 0:
                        outcome_reason = "failover_succeeded"
                    else:
                        outcome_reason = "primary_succeeded"
                    return InitiationOutcome(
                        provider=slug,
                        result=result,
                        failover_used=index > 0 or len(history) > 0,
                        failover_history=history,
                        reservation_token=reservation_token,
                        rejected_providers=tuple(rejected_providers),
                        outcome_reason=outcome_reason,
                    )
                except ProviderQuotaExceededError as exc:
                    # Un refus de quota PSP ne doit pas ouvrir le CircuitBreaker global.
                    raw_code = (exc.code or "").strip()
                    normalized_code = (
                        raw_code
                        if raw_code.upper().startswith("PROVIDER_QUOTA_EXCEEDED")
                        else (
                            f"PROVIDER_QUOTA_EXCEEDED:{raw_code}"
                            if raw_code
                            else "PROVIDER_QUOTA_EXCEEDED"
                        )
                    )
                    logger.info(
                        "provider_quota_rejected",
                        extra={"provider": slug, "code": normalized_code, "amount": amount},
                    )
                    history.append(
                        {
                            "provider": slug,
                            "reason": "provider_quota_rejected",
                            "code": normalized_code,
                        }
                    )
                    rejected_providers.append((slug, amount, normalized_code))
                    outcome_reason = "provider_quota_rejected"
                except BulkheadFullError:
                    history.append({"provider": slug, "reason": "bulkhead_full"})
                    outcome_reason = "bulkhead_full"
                except Exception as exc:
                    await self._circuit_breaker.record_failure(slug)
                    history.append({"provider": slug, "reason": type(exc).__name__})
                    outcome_reason = type(exc).__name__

            if outcome_reason is None:
                outcome_reason = "all_providers_unavailable"
            raise UpstreamProvidersUnavailableError(
                "Tous les prestataires compatibles sont indisponibles ou en échec."
            )
        finally:
            # Libération systématique de la réservation si aucun PSP n'a abouti ou en mode direct.
            if not succeeded or auto_finalize_success:
                await invoke_finalize_selection(
                    self._router,
                    reservation_token,
                    succeeded=succeeded,
                    selected_provider=selected_provider,
                    rejected_providers=tuple(rejected_providers),
                    succeeded_amount=amount if succeeded else None,
                    tenant_id=tenant_id,
                    mode=mode,
                    currency=currency.upper(),
                    outcome_reason=outcome_reason,
                )
