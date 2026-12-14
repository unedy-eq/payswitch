"""@brief Cas d'usage d'initiation de paiement : routage multi-critères, Circuit Breaker et Bulkhead."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from app.application.plugin_loader import ProviderNotFoundError, ProviderRegistry
from app.domain.circuit_breaker import BulkheadFullError, CircuitBreaker, ProviderBulkhead
from app.domain.entities import PaymentCandidate, ProviderManifest, ProviderPaymentResult
from app.domain.ports import RouterExtensionPort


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
    ) -> InitiationOutcome:
        """@brief Sélectionne le meilleur PSP sain et bascule en < 10 ms si un circuit est ouvert.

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

        ranked = await self._router.rank_candidates(
            compatible,
            country=country.upper(),
            currency=currency.upper(),
            payment_method=payment_method,
        )
        if preferred_provider:
            pref = preferred_provider.strip().lower()
            ranked = sorted(ranked, key=lambda c: 0 if c.provider == pref else 1)

        history: list[dict[str, Any]] = []
        for index, candidate in enumerate(ranked):
            slug = candidate.provider
            if not await self._circuit_breaker.allow_request(slug):
                history.append({"provider": slug, "reason": "circuit_open"})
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
                return InitiationOutcome(
                    provider=slug,
                    result=result,
                    failover_used=index > 0 or len(history) > 0,
                    failover_history=history,
                )
            except BulkheadFullError:
                history.append({"provider": slug, "reason": "bulkhead_full"})
            except Exception as exc:
                await self._circuit_breaker.record_failure(slug)
                history.append({"provider": slug, "reason": type(exc).__name__})

        raise UpstreamProvidersUnavailableError(
            "Tous les prestataires compatibles sont indisponibles ou en échec."
        )
