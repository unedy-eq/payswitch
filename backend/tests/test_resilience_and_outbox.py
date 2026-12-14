"""@brief Tests Résilience Zéro-Pause : CircuitBreaker, Bulkhead, TokenCache et Outbox Solo."""

from __future__ import annotations

import uuid
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.application.dispatch_outbox import OutboxDispatcher
from app.application.initiate_payment import InitiatePaymentUseCase
from app.application.plugin_loader import ProviderRegistry
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.domain.entities import (
    NormalizedWebhookEvent,
    PaymentCandidate,
    ProviderManifest,
    ProviderPaymentResult,
)
from app.domain.ports import BasePaymentProvider
from app.infrastructure.persistence.database import Base
from app.infrastructure.persistence.models import Payment, Tenant, WebhookDelivery
from app.infrastructure.persistence.outbox_repository import SqlAlchemyOutboxRepository
from app.infrastructure.resilience.stores import InMemoryCircuitStore, InMemoryTokenCache
from app.infrastructure.security.auth import compute_webhook_signature, validate_outbound_webhook_url


class _FailingProvider(BasePaymentProvider):
    """@brief Simule un PSP en panne 5xx pour tester l'ouverture du Circuit Breaker."""

    def __init__(self, slug: str) -> None:
        self.manifest = ProviderManifest(
            slug=slug,
            display_name=slug.upper(),
            region="Ouest",
            countries=frozenset({"BJ"}),
            currencies=frozenset({"XOF"}),
            methods=frozenset({"mobile_money"}),
            credentials_schema=(),
        )

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        return False

    async def create_payment(self, credentials: dict[str, str], mode: str, **kwargs: Any) -> ProviderPaymentResult:
        raise RuntimeError("Upstream 503 Service Unavailable")

    async def get_payment_status(self, credentials: dict[str, str], mode: str, provider_reference: str) -> str:
        return "FAILED"

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        return NormalizedWebhookEvent("ref", "FAILED", "payment.failed")

    async def refund_payment(
        self, credentials: dict[str, str], mode: str, provider_reference: str, amount: int | None = None
    ) -> bool:
        return False


class _HealthyProvider(BasePaymentProvider):
    """@brief Simule un PSP sain servant de secours lors d'une bascule < 10 ms."""

    def __init__(self, slug: str) -> None:
        self.manifest = ProviderManifest(
            slug=slug,
            display_name=slug.upper(),
            region="Ouest",
            countries=frozenset({"BJ"}),
            currencies=frozenset({"XOF"}),
            methods=frozenset({"mobile_money"}),
            credentials_schema=(),
        )

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        return True

    async def create_payment(self, credentials: dict[str, str], mode: str, **kwargs: Any) -> ProviderPaymentResult:
        return ProviderPaymentResult("ok_ref_1", "https://pay.test/ok_ref_1", "PENDING")

    async def get_payment_status(self, credentials: dict[str, str], mode: str, provider_reference: str) -> str:
        return "SUCCEEDED"

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        return NormalizedWebhookEvent("ok_ref_1", "SUCCEEDED", "payment.succeeded")

    async def refund_payment(
        self, credentials: dict[str, str], mode: str, provider_reference: str, amount: int | None = None
    ) -> bool:
        return True


async def test_circuit_breaker_opens_and_fails_over_instantly() -> None:
    """@brief Vérifie qu'un PSP défaillant ouvre son circuit et bascule sans pause sur le PSP #2."""
    registry = ProviderRegistry()
    registry.register(_FailingProvider("fedapay"))
    registry.register(_HealthyProvider("pawapay"))

    cb = CircuitBreaker(InMemoryCircuitStore(), failure_threshold=2, recovery_timeout_seconds=60.0)
    use_case = InitiatePaymentUseCase(
        registry=registry,
        circuit_breaker=cb,
        bulkhead=ProviderBulkhead(max_concurrent_per_provider=10),
    )

    candidates = [
        PaymentCandidate("fedapay", 1, frozenset(), {"secret_key": "a"}),
        PaymentCandidate("pawapay", 2, frozenset(), {"api_token": "b"}),
    ]

    # 1er et 2e appels : fedapay échoue -> bascule vers pawapay -> circuit fedapay s'ouvre
    for _ in range(2):
        outcome = await use_case.execute(
            candidates,
            mode="live",
            amount=15000,
            currency="XOF",
            country="BJ",
            description="Test",
            return_url="https://merchant.test/ret",
            cancel_url=None,
            customer={},
            idempotency_key=str(uuid.uuid4()),
            webhook_url_builder=lambda s: f"https://api.test/hook/{s}",
        )
        assert outcome.provider == "pawapay"
        assert outcome.failover_used is True

    # 3e appel : le circuit fedapay est OPEN -> ignoré immédiatement (`circuit_open`)
    outcome_3 = await use_case.execute(
        candidates,
        mode="live",
        amount=15000,
        currency="XOF",
        country="BJ",
        description="Test 3",
        return_url="https://merchant.test/ret",
        cancel_url=None,
        customer={},
        idempotency_key=str(uuid.uuid4()),
        webhook_url_builder=lambda s: f"https://api.test/hook/{s}",
    )
    assert outcome_3.provider == "pawapay"
    assert outcome_3.failover_history == [{"provider": "fedapay", "reason": "circuit_open"}]


async def test_token_cache_and_solo_outbox_delivery_without_redis() -> None:
    """@brief Vérifie TokenCachePort + livraison Outbox sans Redis en Mode Solo."""
    cache = InMemoryTokenCache()
    await cache.set_token("mtn:tenant1", "tok_abc", ttl_seconds=120)
    assert await cache.get_token("mtn:tenant1") == "tok_abc"

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as db:
        tenant = Tenant(name="Client Solo", slug="client-solo", webhook_url="https://merchant.example.com/hook")
        db.add(tenant)
        await db.flush()
        payment = Payment(
            tenant_id=tenant.id,
            idempotency_key="idem-solo-1",
            mode="live",
            amount=5000,
            currency="XOF",
            country="BJ",
            status="SUCCEEDED",
            provider="fedapay",
        )
        db.add(payment)
        await db.flush()
        db.add(
            WebhookDelivery(
                tenant_id=tenant.id,
                payment_id=payment.id,
                event_type="payment.succeeded",
                payload={"event_id": "evt_1", "type": "payment.succeeded"},
            )
        )
        await db.commit()
        tenant_id = tenant.id

    delivered_headers: dict[str, str] = {}

    def _mock_transport(request: httpx.Request) -> httpx.Response:
        delivered_headers.update({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_transport)) as client:
        dispatcher = OutboxDispatcher(
            repository=SqlAlchemyOutboxRepository(factory),
            http_client=client,
            signature_fn=compute_webhook_signature,
            url_validator_fn=validate_outbound_webhook_url,
        )

        async def _resolver(tid: uuid.UUID) -> tuple[str, str] | None:
            if tid == tenant_id:
                return ("https://merchant.example.com/hook", "whsec_merchant_123")
            return None

        processed = await dispatcher.process_batch(target_resolver=_resolver)
        assert processed == 1
        assert delivered_headers["x-payswitch-event"] == "payment.succeeded"
        assert delivered_headers["x-payswitch-signature"].startswith("v1=")

    async with factory() as verify_db:
        row = (await verify_db.execute(select(WebhookDelivery))).scalar_one()
        assert row.status == "DELIVERED"
        assert row.last_http_status == 200

    await engine.dispose()
