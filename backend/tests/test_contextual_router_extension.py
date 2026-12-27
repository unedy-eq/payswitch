"""@brief Tests TDD (RED) pour `RoutingContext`, `RoutingDecision` et `ContextualRouterExtensionPort`."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from typing import Any, cast

import pytest

from app.application.initiate_payment import (
    InitiatePaymentUseCase,
    UpstreamProvidersUnavailableError,
)
from app.application.plugin_loader import ProviderRegistry
from app.domain import entities, ports
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.domain.entities import (
    NormalizedWebhookEvent,
    PaymentCandidate,
    ProviderManifest,
    ProviderPaymentResult,
)
from app.domain.ports import BasePaymentProvider
from app.infrastructure.resilience.stores import InMemoryCircuitStore


class _StubPspProvider(BasePaymentProvider):
    """@brief Connecteur PSP factice configurable en succès ou en échec pour tester le routage."""

    def __init__(self, slug: str, *, should_fail: bool = False) -> None:
        """@brief Initialise un connecteur factice compatible BJ/XOF."""
        self._should_fail = should_fail
        self.create_calls = 0
        self.manifest = ProviderManifest(
            slug=slug,
            display_name=slug.upper(),
            region="uemoa",
            countries=frozenset({"BJ", "CI"}),
            currencies=frozenset({"XOF"}),
            methods=frozenset({"mobile_money", "card"}),
            credentials_schema=(),
        )

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Retourne toujours True dans le stub."""
        return True

    async def create_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        **kwargs: Any,
    ) -> ProviderPaymentResult:
        """@brief Retourne un paiement PENDING ou lève RuntimeError si `should_fail=True`."""
        self.create_calls += 1
        if self._should_fail:
            raise RuntimeError(f"Panne simulée sur {self.manifest.slug}")
        return ProviderPaymentResult(
            provider_reference=f"{self.manifest.slug}_ref_{self.create_calls}",
            checkout_url=f"https://checkout.example.test/{self.manifest.slug}",
            status="PENDING",
            raw_meta={"mode": mode},
        )

    async def get_payment_status(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
    ) -> str:
        """@brief Retourne SUCCEEDED."""
        return "SUCCEEDED"

    def verify_and_parse_webhook(
        self,
        credentials: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> NormalizedWebhookEvent:
        """@brief Retourne un événement webhook factice."""
        return NormalizedWebhookEvent("ref_stub", "SUCCEEDED", "payment.succeeded")

    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Retourne False dans le stub."""
        return False


class _LegacyRouterExtension:
    """@brief Implémentation classique de `RouterExtensionPort` sans `select_candidates`."""

    def __init__(self) -> None:
        """@brief Initialise le compteur d'appels à `rank_candidates`."""
        self.rank_calls = 0

    async def rank_candidates(
        self,
        candidates: Sequence[PaymentCandidate],
        *,
        country: str,
        currency: str,
        payment_method: str | None,
    ) -> list[PaymentCandidate]:
        """@brief Trie par priorité décroissante inversée pour prouver l'appel au routeur legacy."""
        self.rank_calls += 1
        return sorted(candidates, key=lambda c: c.priority)


def _make_use_case(
    providers: Sequence[BasePaymentProvider],
    router_extension: Any,
) -> InitiatePaymentUseCase:
    """@brief Assemble `InitiatePaymentUseCase` avec un registre et une résilience en mémoire."""
    registry = ProviderRegistry()
    for provider in providers:
        registry.register(provider)
    store = InMemoryCircuitStore()
    return InitiatePaymentUseCase(
        registry=registry,
        circuit_breaker=CircuitBreaker(store),
        bulkhead=ProviderBulkhead(),
        router_extension=router_extension,
    )


def _sample_candidates() -> list[PaymentCandidate]:
    """@brief Retourne deux candidats actifs BJ/XOF avec priorités distinctes."""
    return [
        PaymentCandidate(
            provider="primary_psp",
            priority=1,
            supported_countries=frozenset({"BJ"}),
            credentials={"api_key": "k1"},
        ),
        PaymentCandidate(
            provider="secondary_psp",
            priority=2,
            supported_countries=frozenset({"BJ"}),
            credentials={"api_key": "k2"},
        ),
    ]


async def test_legacy_router_extension_port_backward_compatibility() -> None:
    """@brief Vérifie qu'un `RouterExtensionPort` classique reste 100 % compatible."""
    legacy_router = _LegacyRouterExtension()
    primary = _StubPspProvider("primary_psp")
    secondary = _StubPspProvider("secondary_psp")
    use_case = _make_use_case([primary, secondary], legacy_router)

    outcome = await use_case.execute(
        _sample_candidates(),
        mode="test",
        amount=15000,
        currency="XOF",
        country="BJ",
        description="Paiement legacy router",
        return_url="https://merchant.example.com/return",
        cancel_url="https://merchant.example.com/cancel",
        customer={"email": "client@example.com"},
        idempotency_key="idem_legacy_router_001",
        webhook_url_builder=lambda slug: f"https://api.example.com/v1/webhooks/inbound/{slug}",
        payment_method="mobile_money",
    )

    assert legacy_router.rank_calls == 1
    assert outcome.provider == "primary_psp"
    assert outcome.failover_used is False
    assert outcome.failover_history == []


async def test_contextual_router_propagates_preflight_history_and_failover_used() -> None:
    """@brief Vérifie `RoutingContext`, `RoutingDecision`, `preflight_history` et `failover_used=True`."""
    routing_context_cls = getattr(entities, "RoutingContext", None)
    routing_decision_cls = getattr(entities, "RoutingDecision", None)
    contextual_port = getattr(ports, "ContextualRouterExtensionPort", None)

    assert routing_context_cls is not None, "RoutingContext doit être défini dans app.domain.entities."
    assert callable(routing_decision_cls), "RoutingDecision doit être défini dans app.domain.entities."
    assert contextual_port is not None, "ContextualRouterExtensionPort doit être défini dans app.domain.ports."
    decision_factory = cast(Callable[..., Any], routing_decision_cls)

    tenant_id = uuid.uuid4()
    observed_contexts: list[Any] = []
    finalizations: list[tuple[str | None, bool, str | None]] = []

    class _SmartContextualRouter:
        """@brief Routeur contextuel simulant une bascule pré-appel réseau avec réservation."""

        async def rank_candidates(
            self,
            candidates: Sequence[PaymentCandidate],
            *,
            country: str,
            currency: str,
            payment_method: str | None,
        ) -> list[PaymentCandidate]:
            """@brief Repli statique non utilisé lorsque `select_candidates` est présent."""
            return list(candidates)

        async def select_candidates(
            self,
            candidates: Sequence[PaymentCandidate],
            *,
            context: Any,
        ) -> Any:
            """@brief Exclut `primary_psp` en pré-vol et retourne `secondary_psp` avec trace."""
            observed_contexts.append(context)
            secondary_only = [c for c in candidates if c.provider == "secondary_psp"]
            return decision_factory(
                ranked=secondary_only,
                preflight_history=[{"provider": "primary_psp", "reason": "preflight_quota_exceeded"}],
                reservation_token="res_tok_001",
            )

        async def finalize_selection(
            self,
            reservation_token: str | None,
            *,
            succeeded: bool,
            selected_provider: str | None,
        ) -> None:
            """@brief Enregistre l'appel de libération/confirmation de réservation."""
            finalizations.append((reservation_token, succeeded, selected_provider))

    primary = _StubPspProvider("primary_psp")
    secondary = _StubPspProvider("secondary_psp")
    use_case = _make_use_case([primary, secondary], _SmartContextualRouter())

    execute_fn = cast(Any, use_case.execute)
    outcome = await execute_fn(
        _sample_candidates(),
        tenant_id=tenant_id,
        mode="live",
        amount=25000,
        currency="XOF",
        country="BJ",
        description="Paiement routage contextuel",
        return_url="https://merchant.example.com/return",
        cancel_url=None,
        customer={"email": "client@example.com"},
        idempotency_key="idem_ctx_router_001",
        webhook_url_builder=lambda slug: f"https://api.example.com/v1/webhooks/inbound/{slug}",
        payment_method="mobile_money",
        preferred_provider="primary_psp",
    )

    assert len(observed_contexts) == 1
    ctx = observed_contexts[0]
    assert isinstance(ctx, routing_context_cls)
    assert ctx.tenant_id == tenant_id
    assert ctx.mode == "live"
    assert ctx.amount == 25000
    assert ctx.currency == "XOF"
    assert ctx.country == "BJ"
    assert ctx.payment_method == "mobile_money"
    assert ctx.preferred_provider == "primary_psp"

    assert primary.create_calls == 0
    assert secondary.create_calls == 1
    assert outcome.provider == "secondary_psp"
    assert outcome.failover_used is True
    assert outcome.failover_history == [{"provider": "primary_psp", "reason": "preflight_quota_exceeded"}]
    assert finalizations == [("res_tok_001", True, "secondary_psp")]


async def test_contextual_router_finalizes_selection_false_when_all_psps_fail() -> None:
    """@brief Vérifie que `finalize_selection(token, succeeded=False)` est appelé si tous les PSP échouent."""
    routing_decision_cls = getattr(entities, "RoutingDecision", None)
    assert callable(routing_decision_cls), "RoutingDecision doit être défini dans app.domain.entities."
    decision_factory = cast(Callable[..., Any], routing_decision_cls)

    finalizations: list[tuple[str | None, bool, str | None]] = []

    class _FailingReservationRouter:
        """@brief Routeur contextuel avec jeton de réservation devant être libéré en cas d'échec."""

        async def rank_candidates(
            self,
            candidates: Sequence[PaymentCandidate],
            *,
            country: str,
            currency: str,
            payment_method: str | None,
        ) -> list[PaymentCandidate]:
            """@brief Repli statique."""
            return list(candidates)

        async def select_candidates(
            self,
            candidates: Sequence[PaymentCandidate],
            *,
            context: Any,
        ) -> Any:
            """@brief Retourne tous les candidats avec un jeton de réservation."""
            return decision_factory(
                ranked=list(candidates),
                preflight_history=[],
                reservation_token="res_tok_fail_999",
            )

        async def finalize_selection(
            self,
            reservation_token: str | None,
            *,
            succeeded: bool,
            selected_provider: str | None,
        ) -> None:
            """@brief Trace l'appel de libération de réservation."""
            finalizations.append((reservation_token, succeeded, selected_provider))

    primary = _StubPspProvider("primary_psp", should_fail=True)
    secondary = _StubPspProvider("secondary_psp", should_fail=True)
    use_case = _make_use_case([primary, secondary], _FailingReservationRouter())

    execute_fn = cast(Any, use_case.execute)
    with pytest.raises(UpstreamProvidersUnavailableError):
        await execute_fn(
            _sample_candidates(),
            tenant_id=uuid.uuid4(),
            mode="test",
            amount=10000,
            currency="XOF",
            country="BJ",
            description="Paiement en échec total",
            return_url="https://merchant.example.com/return",
            cancel_url=None,
            customer={"email": "client@example.com"},
            idempotency_key="idem_ctx_fail_001",
            webhook_url_builder=lambda slug: f"https://api.example.com/v1/webhooks/inbound/{slug}",
        )

    assert finalizations == [("res_tok_fail_999", False, None)]
