"""@brief Tests BDD/TDD : précision BIGINT (TND/LYD/XOF/EUR), CircuitBreaker < 10 ms et smoke E2E Mode Solo."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import statistics
import time
import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.application.dispatch_outbox import OutboxDispatcher
from app.application.initiate_payment import InitiatePaymentUseCase
from app.application.plugin_loader import ProviderRegistry
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.domain.currencies import from_minor_units, to_minor_units
from app.domain.entities import (
    CredentialFieldSchema,
    NormalizedWebhookEvent,
    PaymentCandidate,
    ProviderManifest,
    ProviderPaymentResult,
)
from app.domain.ports import BasePaymentProvider
from app.infrastructure.config import get_settings
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.main import create_app
from app.infrastructure.persistence.database import Base, get_db
from app.infrastructure.persistence.models import ApiKey, ProviderConfig, Tenant
from app.infrastructure.persistence.outbox_repository import SqlAlchemyOutboxRepository
from app.infrastructure.resilience.http_pool import create_shared_http_client
from app.infrastructure.resilience.stores import InMemoryCircuitStore, InMemoryTokenCache
from app.infrastructure.security.auth import (
    compute_webhook_signature,
    generate_api_key,
    validate_outbound_webhook_url,
)
from app.infrastructure.security.crypto import AesGcmSecretCipher
from app.infrastructure.security.rate_limit import InMemoryRateLimiter


@pytest.fixture(autouse=True)
def _configure_test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """@brief Configure un environnement de test déterministe en Mode Solo sans Redis.

    @param monkeypatch Fixture pytest d'injection de variables d'environnement.
    """
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DEPLOYMENT_MODE", "solo")
    monkeypatch.setenv("MASTER_ENCRYPTION_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))
    monkeypatch.setenv("IP_HASH_SALT", "test_salt_tnd_smoke_123456")
    monkeypatch.setenv("ADMIN_SESSION_SECRET", "test_admin_secret_tnd_smoke_1234567890")
    monkeypatch.setenv("ENTROPY_EXTERNAL_ENABLED", "false")
    monkeypatch.delenv("REDIS_URL", raising=False)
    get_settings.cache_clear()


class _MultiCurrencySmokeAdapter(BasePaymentProvider):
    """@brief Adaptateur PSP de test multi-devises (TND, LYD, XOF, EUR) avec signature HMAC sur raw_body."""

    def __init__(self, slug: str = "solo_psp") -> None:
        """@brief Initialise l'adaptateur multi-devises de test.

        @param slug Identifiant technique unique du prestataire simulé.
        """
        self.manifest = ProviderManifest(
            slug=slug,
            display_name="Solo Multi-Currency PSP",
            region="Pan-Africain",
            countries=frozenset({"TN", "LY", "BJ", "FR"}),
            currencies=frozenset({"TND", "LYD", "XOF", "EUR"}),
            methods=frozenset({"mobile_money", "card"}),
            credentials_schema=(
                CredentialFieldSchema(
                    name="secret_key",
                    label="Secret Key",
                    secret=True,
                    required=True,
                    placeholder="sk_live_...",
                ),
            ),
            supports_sandbox=True,
            supports_refund=True,
        )
        self._seq = 0

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Valide la présence d'une clé secrète conforme pour les tests.

        @param credentials Identifiants déchiffrés du prestataire.
        @param mode Environnement d'exécution (`live` ou `test`).
        @return `True` si la clé secrète est renseignée.
        """
        return bool(credentials.get("secret_key"))

    async def create_payment(
        self, credentials: dict[str, str], mode: str, **kwargs: Any
    ) -> ProviderPaymentResult:
        """@brief Simule la création d'un paiement en conservant le montant entier exact.

        @param credentials Identifiants déchiffrés du prestataire.
        @param mode Environnement d'exécution (`live` ou `test`).
        @param kwargs Paramètres de paiement transmis par l'orchestrateur.
        @return Résultat normalisé en statut `PENDING`.
        """
        self._seq += 1
        ref = f"solo_ref_{self._seq}"
        return ProviderPaymentResult(
            provider_reference=ref,
            checkout_url=f"https://psp.example.test/checkout/{ref}",
            status="PENDING",
            raw_meta={"amount": kwargs.get("amount"), "currency": kwargs.get("currency")},
        )

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Retourne le statut normalisé d'une transaction simulée.

        @param credentials Identifiants déchiffrés du prestataire.
        @param mode Environnement d'exécution (`live` ou `test`).
        @param provider_reference Référence du paiement chez le PSP.
        @return Statut normalisé `SUCCEEDED`.
        """
        return "SUCCEEDED"

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        """@brief Vérifie la signature HMAC-SHA256 sur les octets bruts `raw_body` en temps constant.

        @param credentials Identifiants déchiffrés du prestataire.
        @param headers En-têtes HTTP normalisés en minuscules.
        @param raw_body Corps brut non parsé du webhook entrant.
        @return Événement webhook normalisé `payment.succeeded`.
        @throws ValueError Si la signature HMAC est absente ou invalide.
        """
        secret = credentials["secret_key"].encode("utf-8")
        expected = hmac.new(secret, raw_body, hashlib.sha256).hexdigest()
        received = headers.get("x-solo-signature", "")
        if not hmac.compare_digest(expected, received):
            raise ValueError("Signature webhook HMAC invalide.")
        payload = json.loads(raw_body.decode("utf-8"))
        amount = int(payload["amount"])
        fee = 250
        return NormalizedWebhookEvent(
            provider_reference=str(payload["ref"]),
            new_status="SUCCEEDED",
            event_type="payment.succeeded",
            provider_fee=fee,
            net_amount=max(amount - fee, 0),
        )

    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Simule un remboursement accepté.

        @param credentials Identifiants déchiffrés du prestataire.
        @param mode Environnement d'exécution (`live` ou `test`).
        @param provider_reference Référence PSP à rembourser.
        @param amount Montant optionnel en plus petite unité.
        @return `True`.
        """
        return True


class _CountingFailingProvider(BasePaymentProvider):
    """@brief PSP primaire défaillant comptant chaque tentative afin de prouver le court-circuit OPEN."""

    def __init__(self, slug: str) -> None:
        """@brief Initialise le PSP primaire en panne simulée.

        @param slug Identifiant technique du prestataire.
        """
        self.call_count = 0
        self.manifest = ProviderManifest(
            slug=slug,
            display_name=slug.upper(),
            region="Nord",
            countries=frozenset({"TN", "BJ"}),
            currencies=frozenset({"TND", "XOF"}),
            methods=frozenset({"mobile_money", "card"}),
            credentials_schema=(),
        )

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Retourne `False` pour un prestataire en panne."""
        return False

    async def create_payment(
        self, credentials: dict[str, str], mode: str, **kwargs: Any
    ) -> ProviderPaymentResult:
        """@brief Compte l'appel puis simule une panne amont 503.

        @throws RuntimeError Systématiquement pour ouvrir le circuit.
        """
        self.call_count += 1
        raise RuntimeError("Upstream PSP 503 Service Unavailable")

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Retourne `FAILED` pour le PSP défaillant."""
        return "FAILED"

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        """@brief Retourne un événement d'échec minimal."""
        return NormalizedWebhookEvent("fail_ref", "FAILED", "payment.failed")

    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Retourne `False` pour le PSP défaillant."""
        return False


class _FastHealthyProvider(BasePaymentProvider):
    """@brief PSP secondaire sain utilisé pour mesurer la latence pure de bascule du CircuitBreaker."""

    def __init__(self, slug: str) -> None:
        """@brief Initialise le PSP secondaire sain.

        @param slug Identifiant technique du prestataire.
        """
        self.call_count = 0
        self.manifest = ProviderManifest(
            slug=slug,
            display_name=slug.upper(),
            region="Nord",
            countries=frozenset({"TN", "BJ"}),
            currencies=frozenset({"TND", "XOF"}),
            methods=frozenset({"mobile_money", "card"}),
            credentials_schema=(),
        )

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Retourne `True` pour un prestataire sain."""
        return True

    async def create_payment(
        self, credentials: dict[str, str], mode: str, **kwargs: Any
    ) -> ProviderPaymentResult:
        """@brief Incrémente le compteur d'appels et retourne immédiatement un paiement `PENDING`."""
        self.call_count += 1
        ref = f"backup_ref_{self.call_count}"
        return ProviderPaymentResult(ref, f"https://backup.example.test/pay/{ref}", "PENDING")

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Retourne `SUCCEEDED`."""
        return "SUCCEEDED"

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        """@brief Retourne un événement `SUCCEEDED` minimal."""
        return NormalizedWebhookEvent("backup_ref_1", "SUCCEEDED", "payment.succeeded")

    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Retourne `True`."""
        return True


@dataclass(slots=True)
class _SoloHarness:
    """@brief Harnais complet Mode Solo (FastAPI, SQLite mémoire, conteneur sans Redis et marchand)."""

    app: FastAPI
    container: RuntimeContainer
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    tenant_id: uuid.UUID
    api_key: str
    provider_secret: str
    webhook_url: str
    webhook_secret: str


async def _build_solo_harness() -> _SoloHarness:
    """@brief Monte une instance PaySwitch Mode Solo complète sans Redis avec base SQLite en mémoire.

    @return Harnais prêt pour les appels HTTP ASGI et l'exécution de l'OutboxDispatcher.
    """
    cfg = get_settings()
    registry = ProviderRegistry()
    registry.register(_MultiCurrencySmokeAdapter("solo_psp"))

    cipher = AesGcmSecretCipher(settings=cfg)
    circuit_store = InMemoryCircuitStore()
    container = RuntimeContainer(
        settings=cfg,
        http_client=create_shared_http_client(),
        registry=registry,
        cipher=cipher,
        circuit_store=circuit_store,
        token_cache=InMemoryTokenCache(),
        rate_limiter=InMemoryRateLimiter(),
        circuit_breaker=CircuitBreaker(circuit_store),
        bulkhead=ProviderBulkhead(),
    )

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    provider_secret = "sk_live_solo_psp_987654321"
    webhook_url = "https://merchant.example.com/webhooks/payswitch"
    webhook_secret = "whsec_solo_merchant_secret_12345"

    async with session_factory() as db:
        tenant = Tenant(name="Marchand Solo E2E", slug="marchand-solo-e2e", webhook_url=webhook_url)
        db.add(tenant)
        await db.flush()

        webhook_secret_enc, _wh_key_version = cipher.encrypt(
            {"secret": webhook_secret},
            tenant_id=tenant.id,
            provider="webhook_outbound",
        )
        tenant.webhook_secret_enc = webhook_secret_enc

        raw_key, key_prefix, key_hash = generate_api_key("live")
        db.add(
            ApiKey(
                tenant_id=tenant.id,
                name="Solo Live Key",
                mode="live",
                key_prefix=key_prefix,
                key_hash=key_hash,
            )
        )

        encrypted_provider_creds, provider_key_version = cipher.encrypt(
            {"secret_key": provider_secret},
            tenant_id=tenant.id,
            provider="solo_psp",
        )
        db.add(
            ProviderConfig(
                tenant_id=tenant.id,
                provider="solo_psp",
                mode="live",
                priority=1,
                is_active=True,
                encrypted_credentials=encrypted_provider_creds,
                key_version=provider_key_version,
                masked_hint="****4321",
                supported_countries=["TN", "LY", "BJ", "FR"],
            )
        )
        await db.commit()
        tenant_id = tenant.id

    app = create_app(container=container, settings=cfg, enable_background_workers=False)

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db

    return _SoloHarness(
        app=app,
        container=container,
        engine=engine,
        session_factory=session_factory,
        tenant_id=tenant_id,
        api_key=raw_key,
        provider_secret=provider_secret,
        webhook_url=webhook_url,
        webhook_secret=webhook_secret,
    )


async def test_tnd_lyd_xof_eur_bigint_precision_and_validation_e2e() -> None:
    """@brief Vérifie la précision BIGINT (0, 2 et 3 décimales) de bout en bout et les rejets 400/422."""
    # 1. Vérification unitaire exacte to_minor_units / from_minor_units sans flottants
    assert to_minor_units(Decimal("25.000"), "TND") == 25000
    assert from_minor_units(25000, "TND") == Decimal("25.000")
    assert str(from_minor_units(25000, "TND")) == "25.000"

    assert to_minor_units(Decimal("12.500"), "LYD") == 12500
    assert from_minor_units(12500, "LYD") == Decimal("12.500")
    assert str(from_minor_units(12500, "LYD")) == "12.500"

    assert to_minor_units(15000, "XOF") == 15000
    assert from_minor_units(15000, "XOF") == Decimal("15000")
    assert str(from_minor_units(15000, "XOF")) == "15000"

    assert to_minor_units(Decimal("19.99"), "EUR") == 1999
    assert from_minor_units(1999, "EUR") == Decimal("19.99")
    assert str(from_minor_units(1999, "EUR")) == "19.99"

    harness = await _build_solo_harness()
    try:
        cases: list[tuple[int, str, str, Decimal]] = [
            (25000, "TND", "TN", Decimal("25.000")),
            (12500, "LYD", "LY", Decimal("12.500")),
            (15000, "XOF", "BJ", Decimal("15000")),
            (1999, "EUR", "FR", Decimal("19.99")),
        ]
        created_by_currency: dict[str, str] = {}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=harness.app), base_url="http://testserver"
        ) as client:
            auth_headers = {"Authorization": f"Bearer {harness.api_key}"}

            # 2. Création des 4 paiements via POST /v1/payments
            for idx, (amount, currency, country, _expected_major) in enumerate(cases, start=1):
                resp = await client.post(
                    "/v1/payments",
                    headers={**auth_headers, "Idempotency-Key": f"idem-curr-{idx}-{currency}"},
                    json={
                        "amount": amount,
                        "currency": currency,
                        "country": country,
                        "payment_method": "card",
                        "description": f"Commande {currency}",
                        "return_url": "https://merchant.example.com/return",
                    },
                )
                assert resp.status_code == 201, resp.text
                body = resp.json()
                assert body["amount"] == amount
                assert isinstance(body["amount"], int)
                assert body["currency"] == currency
                created_by_currency[currency] = body["id"]

            # 3. Relecture via GET /v1/admin/payments sans aucune perte d'arrondi
            list_resp = await client.get("/v1/admin/payments?limit=20&offset=0", headers=auth_headers)
            assert list_resp.status_code == 200
            list_body = list_resp.json()
            assert list_body["total"] == 4
            items_by_id = {item["id"]: item for item in list_body["items"]}

            for amount, currency, _country, expected_major in cases:
                item = items_by_id[created_by_currency[currency]]
                assert item["amount"] == amount
                assert item["currency"] == currency
                assert from_minor_units(int(item["amount"]), str(item["currency"])) == expected_major

            # 4. Rejet devise inconnue XXX -> HTTP 400
            unknown_curr = await client.post(
                "/v1/payments",
                headers={**auth_headers, "Idempotency-Key": "idem-curr-unknown-xxx"},
                json={
                    "amount": 5000,
                    "currency": "XXX",
                    "country": "TN",
                    "description": "Devise inconnue",
                    "return_url": "https://merchant.example.com/return",
                },
            )
            assert unknown_curr.status_code == 400

            # 5. Rejet montant nul (amount=0) et négatif (amount=-100) -> HTTP 422
            for bad_amount in (0, -100):
                bad_resp = await client.post(
                    "/v1/payments",
                    headers={**auth_headers, "Idempotency-Key": f"idem-bad-amount-{bad_amount}"},
                    json={
                        "amount": bad_amount,
                        "currency": "TND",
                        "country": "TN",
                        "description": "Montant invalide",
                        "return_url": "https://merchant.example.com/return",
                    },
                )
                assert bad_resp.status_code == 422
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_circuit_breaker_failover_latency_under_10ms_over_50_calls() -> None:
    """@brief Mesure 50 bascules CircuitBreaker consécutives et vérifie moyenne et p95 < 10.0 ms."""
    primary = _CountingFailingProvider("psp_primary")
    secondary = _FastHealthyProvider("psp_secondary")

    registry = ProviderRegistry()
    registry.register(primary)
    registry.register(secondary)

    cb = CircuitBreaker(InMemoryCircuitStore(), failure_threshold=2, recovery_timeout_seconds=60.0)
    use_case = InitiatePaymentUseCase(
        registry=registry,
        circuit_breaker=cb,
        bulkhead=ProviderBulkhead(max_concurrent_per_provider=50),
    )

    candidates = [
        PaymentCandidate("psp_primary", 1, frozenset({"TN", "BJ"}), {"secret_key": "sk_primary"}),
        PaymentCandidate("psp_secondary", 2, frozenset({"TN", "BJ"}), {"secret_key": "sk_secondary"}),
    ]

    # Phase 1 : 2 échecs consécutifs pour ouvrir le circuit du PSP #1
    for warm_idx in range(2):
        warm_outcome = await use_case.execute(
            candidates,
            mode="live",
            amount=25000,
            currency="TND",
            country="TN",
            description=f"Warmup {warm_idx}",
            return_url="https://merchant.example.com/return",
            cancel_url=None,
            customer={},
            idempotency_key=f"warmup-{warm_idx}",
            webhook_url_builder=lambda slug: f"https://api.example.test/v1/webhooks/inbound/{slug}",
        )
        assert warm_outcome.provider == "psp_secondary"
        assert warm_outcome.failover_used is True

    assert primary.call_count == 2
    assert secondary.call_count == 2

    # Phase 2 : 50 appels consécutifs alors que le circuit du PSP #1 est OPEN
    latencies_ms: list[float] = []
    for idx in range(50):
        t0 = time.perf_counter()
        outcome = await use_case.execute(
            candidates,
            mode="live",
            amount=25000,
            currency="TND",
            country="TN",
            description=f"Benchmark {idx}",
            return_url="https://merchant.example.com/return",
            cancel_url=None,
            customer={},
            idempotency_key=f"bench-{idx}",
            webhook_url_builder=lambda slug: f"https://api.example.test/v1/webhooks/inbound/{slug}",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        assert outcome.provider == "psp_secondary"
        assert outcome.failover_used is True
        assert len(outcome.failover_history) > 0
        assert outcome.failover_history == [{"provider": "psp_primary", "reason": "circuit_open"}]

    # Aucun appel réseau supplémentaire vers le PSP #1 pendant la fenêtre OPEN
    assert primary.call_count == 2
    assert secondary.call_count == 52

    sorted_latencies = sorted(latencies_ms)
    mean_ms = statistics.fmean(sorted_latencies)
    p95_index = math.ceil(0.95 * len(sorted_latencies)) - 1
    p95_ms = sorted_latencies[p95_index]

    assert mean_ms < 10.0, f"Latence moyenne trop élevée : {mean_ms:.3f} ms"
    assert p95_ms < 10.0, f"Latence p95 trop élevée : {p95_ms:.3f} ms"


async def test_solo_mode_e2e_smoke_without_redis() -> None:
    """@brief Smoke E2E Mode Solo complet sans Redis : health, catalog, paiement, webhook HMAC, Outbox et admin."""
    harness = await _build_solo_harness()
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=harness.app), base_url="http://testserver"
        ) as client:
            auth_headers = {"Authorization": f"Bearer {harness.api_key}"}

            # 1. GET /v1/health -> 200
            health_resp = await client.get("/v1/health")
            assert health_resp.status_code == 200
            assert health_resp.json() == {"status": "ok"}

            # 2. Catalogue des prestataires exposés par le registre
            catalog_resp = await client.get("/v1/admin/providers/catalog", headers=auth_headers)
            assert catalog_resp.status_code == 200
            catalog_slugs = [item["slug"] for item in catalog_resp.json()]
            assert "solo_psp" in catalog_slugs

            # 3. POST /v1/payments -> 201 (PENDING)
            pay_resp = await client.post(
                "/v1/payments",
                headers={**auth_headers, "Idempotency-Key": "solo-smoke-ord-1"},
                json={
                    "amount": 25000,
                    "currency": "TND",
                    "country": "TN",
                    "payment_method": "card",
                    "description": "Smoke E2E Solo",
                    "return_url": "https://merchant.example.com/return",
                },
            )
            assert pay_resp.status_code == 201, pay_resp.text
            pay_data = pay_resp.json()
            payment_id = pay_data["id"]
            provider_ref = pay_data["provider_reference"]
            assert pay_data["status"] == "PENDING"
            assert pay_data["provider"] == "solo_psp"

            # 4. Webhook entrant signé HMAC sur raw_body (rejet 401 si signature forgée, puis 200 si valide)
            raw_body = json.dumps({"ref": provider_ref, "amount": 25000}, separators=(",", ":")).encode("utf-8")
            bad_hook = await client.post(
                "/v1/webhooks/inbound/solo_psp",
                headers={"X-Solo-Signature": "forged_signature"},
                content=raw_body,
            )
            assert bad_hook.status_code == 401

            valid_sig = hmac.new(
                harness.provider_secret.encode("utf-8"), raw_body, hashlib.sha256
            ).hexdigest()
            ok_hook = await client.post(
                "/v1/webhooks/inbound/solo_psp",
                headers={"X-Solo-Signature": valid_sig},
                content=raw_body,
            )
            assert ok_hook.status_code == 200
            assert ok_hook.json() == {"status": "ok"}

            # 5. Distribution OutboxDispatcher.process_batch via MockTransport sans Redis
            delivered_requests: list[tuple[dict[str, str], dict[str, Any]]] = []

            def _mock_merchant_webhook(request: httpx.Request) -> httpx.Response:
                headers_lower = {k.lower(): v for k, v in request.headers.items()}
                body_json = json.loads(request.content.decode("utf-8"))
                delivered_requests.append((headers_lower, body_json))
                return httpx.Response(200, json={"received": True})

            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_mock_merchant_webhook)
            ) as outbound_client:
                dispatcher = OutboxDispatcher(
                    repository=SqlAlchemyOutboxRepository(harness.session_factory),
                    http_client=outbound_client,
                    signature_fn=compute_webhook_signature,
                    url_validator_fn=validate_outbound_webhook_url,
                )

                async def _target_resolver(tid: uuid.UUID) -> tuple[str, str] | None:
                    if tid == harness.tenant_id:
                        return (harness.webhook_url, harness.webhook_secret)
                    return None

                processed = await dispatcher.process_batch(target_resolver=_target_resolver)
                assert processed == 1

            assert len(delivered_requests) == 1
            delivered_headers, delivered_body = delivered_requests[0]
            assert delivered_headers["x-payswitch-event"] == "payment.succeeded"
            assert delivered_headers["x-payswitch-signature"].startswith("v1=")
            assert delivered_body["data"]["payment_id"] == payment_id
            assert delivered_body["data"]["amount"] == 25000
            assert delivered_body["data"]["currency"] == "TND"

            # 6. Vérification GET /v1/admin/payments -> status == "SUCCEEDED"
            admin_payments = await client.get("/v1/admin/payments", headers=auth_headers)
            assert admin_payments.status_code == 200
            payment_items = admin_payments.json()["items"]
            assert len(payment_items) == 1
            assert payment_items[0]["id"] == payment_id
            assert payment_items[0]["status"] == "SUCCEEDED"
            assert payment_items[0]["amount"] == 25000

            # 7. Vérification GET /v1/admin/webhooks -> status == "DELIVERED"
            admin_webhooks = await client.get(
                f"/v1/admin/webhooks?payment_id={payment_id}", headers=auth_headers
            )
            assert admin_webhooks.status_code == 200
            webhook_items = admin_webhooks.json()["items"]
            assert len(webhook_items) == 1
            assert webhook_items[0]["payment_id"] == payment_id
            assert webhook_items[0]["event_type"] == "payment.succeeded"
            assert webhook_items[0]["status"] == "DELIVERED"
            assert webhook_items[0]["last_http_status"] == 200
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()
