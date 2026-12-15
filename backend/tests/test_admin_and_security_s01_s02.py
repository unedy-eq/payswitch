"""@brief Tests TDD (RED) : endpoints admin payments/webhooks, S-01 (IDOR) et S-02 (concurrence)."""

from __future__ import annotations

import asyncio
import base64
import os
import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.application.plugin_loader import ProviderRegistry
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.domain.entities import NormalizedWebhookEvent, ProviderManifest, ProviderPaymentResult
from app.domain.ports import BasePaymentProvider
from app.infrastructure.config import get_settings
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.deps import AuthenticatedContext, get_authenticated_context
from app.infrastructure.http.main import create_app
from app.infrastructure.persistence.database import Base, get_db
from app.infrastructure.persistence.models import ApiKey, Payment, ProviderConfig, Tenant, WebhookDelivery
from app.infrastructure.resilience.http_pool import create_shared_http_client
from app.infrastructure.resilience.stores import InMemoryCircuitStore, InMemoryTokenCache
from app.infrastructure.security.auth import generate_api_key
from app.infrastructure.security.crypto import AesGcmSecretCipher
from app.infrastructure.security.rate_limit import InMemoryRateLimiter


@pytest.fixture(autouse=True)
def _configure_test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """@brief Injecte des variables d'environnement de test valides avant chaque test."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DEPLOYMENT_MODE", "solo")
    monkeypatch.setenv("MASTER_ENCRYPTION_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))
    monkeypatch.setenv("IP_HASH_SALT", "test_salt_admin_s01_s02_12345")
    monkeypatch.setenv("ADMIN_SESSION_SECRET", "test_admin_secret_s01_s02_1234567890")
    monkeypatch.setenv("ENTROPY_EXTERNAL_ENABLED", "false")
    get_settings.cache_clear()


class _ConcurrentSampleAdapter(BasePaymentProvider):
    """@brief Adaptateur PSP de test simulant une latence réseau pour éprouver la concurrence S-02."""

    def __init__(self, manifest: ProviderManifest, delay_seconds: float = 0.02) -> None:
        """@brief Initialise l'adaptateur avec un délai simulé sur `create_payment`.

        @param manifest Métadonnées normalisées du prestataire.
        @param delay_seconds Latence asynchrone simulée en secondes.
        """
        self.manifest = manifest
        self._delay_seconds = delay_seconds

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Valide la clé API fictive du prestataire de test."""
        return credentials.get("secret_key", "").startswith("sk_live_sample")

    async def create_payment(
        self, credentials: dict[str, str], mode: str, **kwargs: Any
    ) -> ProviderPaymentResult:
        """@brief Simule un appel PSP asynchrone lent pour provoquer un chevauchement concurrent."""
        await asyncio.sleep(self._delay_seconds)
        unique_ref = f"psp_ref_{uuid.uuid4().hex[:12]}"
        return ProviderPaymentResult(
            provider_reference=unique_ref,
            checkout_url=f"https://psp.test/pay/{unique_ref}",
            status="PENDING",
            raw_meta={"ref": unique_ref},
        )

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Retourne un statut normalisé pour les tests d'intégration."""
        return "SUCCEEDED"

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        """@brief Retourne un événement normalisé minimal."""
        return NormalizedWebhookEvent(
            provider_reference="psp_ref_default",
            new_status="SUCCEEDED",
            event_type="payment.succeeded",
        )

    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Confirme toujours le remboursement en environnement de test."""
        return True


@dataclass(slots=True)
class _TestHarness:
    """@brief Regroupe l'application FastAPI, le moteur SQLite, la session factory et les clés des deux tenants."""

    app: FastAPI
    container: RuntimeContainer
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    tenant_a_id: uuid.UUID
    tenant_b_id: uuid.UUID
    api_key_a: str
    api_key_b: str
    provider_secret_a: str
    webhook_secret_a: str


async def _build_harness(tmp_path: Path) -> _TestHarness:
    """@brief Construit une application isolée avec deux tenants, un PSP actif et une base SQLite dédiée.

    @param tmp_path Répertoire temporaire Pytest pour héberger le fichier SQLite.
    @return Harnais complet prêt pour les requêtes HTTP asynchrones.
    """
    cfg = get_settings()
    registry = ProviderRegistry()
    manifest = ProviderManifest(
        slug="sample_psp",
        display_name="Sample PSP",
        region="Ouest",
        countries=frozenset({"BJ", "CI", "SN"}),
        currencies=frozenset({"XOF", "NGN"}),
        methods=frozenset({"mobile_money", "card"}),
        supports_sandbox=True,
        supports_refund=True,
        credentials_schema=(),
    )
    registry.register(_ConcurrentSampleAdapter(manifest=manifest))

    circuit_store = InMemoryCircuitStore()
    cipher = AesGcmSecretCipher(settings=cfg)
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

    db_path = tmp_path / "payswitch_admin_s01_s02.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    provider_secret_a = "sk_live_sample_secret_tenant_a_9999"
    webhook_secret_a = "whsec_tenant_a_ultra_secret_7777"

    async with factory() as seed_db:
        tenant_a = Tenant(
            name="Marchand Alpha",
            slug="marchand-alpha",
            webhook_url="https://alpha.example.com/webhooks/payswitch",
        )
        tenant_b = Tenant(
            name="Marchand Beta",
            slug="marchand-beta",
            webhook_url="https://beta.example.com/webhooks/payswitch",
        )
        seed_db.add_all([tenant_a, tenant_b])
        await seed_db.flush()

        encrypted_wh_secret, _ = cipher.encrypt(
            {"secret": webhook_secret_a},
            tenant_id=tenant_a.id,
            provider="webhook_outbound",
        )
        tenant_a.webhook_secret_enc = encrypted_wh_secret

        raw_a, pref_a, hash_a = generate_api_key("live")
        raw_b, pref_b, hash_b = generate_api_key("live")
        seed_db.add_all(
            [
                ApiKey(tenant_id=tenant_a.id, name="Key Alpha", mode="live", key_prefix=pref_a, key_hash=hash_a),
                ApiKey(tenant_id=tenant_b.id, name="Key Beta", mode="live", key_prefix=pref_b, key_hash=hash_b),
            ]
        )

        encrypted_creds, key_version = cipher.encrypt(
            {"secret_key": provider_secret_a},
            tenant_id=tenant_a.id,
            provider="sample_psp",
        )
        seed_db.add(
            ProviderConfig(
                tenant_id=tenant_a.id,
                provider="sample_psp",
                mode="live",
                encrypted_credentials=encrypted_creds,
                key_version=key_version,
                masked_hint="****9999",
                priority=1,
                supported_countries=["BJ", "CI", "SN"],
                is_active=True,
            )
        )
        await seed_db.commit()
        tenant_a_id = tenant_a.id
        tenant_b_id = tenant_b.id

    app = create_app(container=container, settings=cfg, enable_background_workers=False)

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db

    return _TestHarness(
        app=app,
        container=container,
        engine=engine,
        session_factory=factory,
        tenant_a_id=tenant_a_id,
        tenant_b_id=tenant_b_id,
        api_key_a=raw_a,
        api_key_b=raw_b,
        provider_secret_a=provider_secret_a,
        webhook_secret_a=webhook_secret_a,
    )


async def test_admin_list_payments_pagination_sorting_filters_and_tenant_isolation(tmp_path: Path) -> None:
    """@brief Vérifie `GET /v1/admin/payments` : pagination, tri desc, filtres et isolation S-01."""
    harness = await _build_harness(tmp_path)
    base_time = datetime(2026, 1, 10, 12, 0, 0, tzinfo=UTC)

    try:
        async with harness.session_factory() as db:
            p1 = Payment(
                tenant_id=harness.tenant_a_id,
                idempotency_key="adm-pay-1",
                mode="live",
                amount=10000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                status="SUCCEEDED",
                provider="sample_psp",
                provider_reference="ref_1",
                created_at=base_time,
                updated_at=base_time,
            )
            p2 = Payment(
                tenant_id=harness.tenant_a_id,
                idempotency_key="adm-pay-2",
                mode="test",
                amount=25000,
                currency="NGN",
                country="NG",
                payment_method="card",
                status="PENDING",
                provider="alt_psp",
                provider_reference="ref_2",
                created_at=base_time + timedelta(minutes=1),
                updated_at=base_time + timedelta(minutes=1),
            )
            p3 = Payment(
                tenant_id=harness.tenant_a_id,
                idempotency_key="adm-pay-3",
                mode="live",
                amount=5000,
                currency="XOF",
                country="CI",
                payment_method="mobile_money",
                status="FAILED",
                provider="sample_psp",
                provider_reference="ref_3",
                created_at=base_time + timedelta(minutes=2),
                updated_at=base_time + timedelta(minutes=2),
            )
            p_other_tenant = Payment(
                tenant_id=harness.tenant_b_id,
                idempotency_key="adm-pay-b-1",
                mode="live",
                amount=99000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                status="SUCCEEDED",
                provider="sample_psp",
                provider_reference="ref_b_1",
                created_at=base_time + timedelta(minutes=5),
                updated_at=base_time + timedelta(minutes=5),
            )
            db.add_all([p1, p2, p3, p_other_tenant])
            await db.commit()
            p1_id, p2_id, p3_id, p_other_id = str(p1.id), str(p2.id), str(p3.id), str(p_other_tenant.id)

        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers_a = {"Authorization": f"Bearer {harness.api_key_a}"}

            # Listing complet : ordre created_at décroissant + isolation tenant (p_other_id exclu)
            res = await client.get("/v1/admin/payments", headers=headers_a)
            assert res.status_code == 200
            body = res.json()
            assert body["total"] == 3
            assert body["offset"] == 0
            assert 1 <= body["limit"] <= 100
            returned_ids = [item["id"] for item in body["items"]]
            assert returned_ids == [p3_id, p2_id, p1_id]
            assert p_other_id not in returned_ids

            # Pagination stricte limit / offset
            res_page = await client.get("/v1/admin/payments?limit=1&offset=1", headers=headers_a)
            assert res_page.status_code == 200
            page_body = res_page.json()
            assert page_body["total"] == 3
            assert page_body["limit"] == 1
            assert page_body["offset"] == 1
            assert [item["id"] for item in page_body["items"]] == [p2_id]

            # Filtres unitaires et combinés : status, provider, country, currency, mode
            res_status = await client.get("/v1/admin/payments?status=SUCCEEDED", headers=headers_a)
            assert res_status.status_code == 200
            assert [item["id"] for item in res_status.json()["items"]] == [p1_id]
            assert res_status.json()["total"] == 1

            res_provider = await client.get("/v1/admin/payments?provider=alt_psp", headers=headers_a)
            assert res_provider.status_code == 200
            assert [item["id"] for item in res_provider.json()["items"]] == [p2_id]

            res_country = await client.get("/v1/admin/payments?country=CI", headers=headers_a)
            assert res_country.status_code == 200
            assert [item["id"] for item in res_country.json()["items"]] == [p3_id]

            res_currency = await client.get("/v1/admin/payments?currency=NGN", headers=headers_a)
            assert res_currency.status_code == 200
            assert [item["id"] for item in res_currency.json()["items"]] == [p2_id]

            res_mode = await client.get("/v1/admin/payments?mode=test", headers=headers_a)
            assert res_mode.status_code == 200
            assert [item["id"] for item in res_mode.json()["items"]] == [p2_id]

            res_combined = await client.get(
                "/v1/admin/payments?provider=sample_psp&mode=live&currency=XOF&country=BJ&status=SUCCEEDED",
                headers=headers_a,
            )
            assert res_combined.status_code == 200
            assert res_combined.json()["total"] == 1
            assert [item["id"] for item in res_combined.json()["items"]] == [p1_id]

            # Validation stricte des bornes limit (1..100) et offset (>= 0)
            assert (await client.get("/v1/admin/payments?limit=0", headers=headers_a)).status_code == 422
            assert (await client.get("/v1/admin/payments?limit=101", headers=headers_a)).status_code == 422
            assert (await client.get("/v1/admin/payments?offset=-1", headers=headers_a)).status_code == 422
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_admin_list_webhooks_pagination_filters_isolation_and_no_secret_leak(tmp_path: Path) -> None:
    """@brief Vérifie `GET /v1/admin/webhooks` : pagination, tri desc, filtres, S-01 et zéro secret."""
    harness = await _build_harness(tmp_path)
    base_time = datetime(2026, 1, 12, 9, 0, 0, tzinfo=UTC)

    try:
        async with harness.session_factory() as db:
            pay_a1 = Payment(
                tenant_id=harness.tenant_a_id,
                idempotency_key="wh-pay-a1",
                mode="live",
                amount=12000,
                currency="XOF",
                country="BJ",
                status="SUCCEEDED",
                provider="sample_psp",
                provider_reference="ref_wh_a1",
            )
            pay_a2 = Payment(
                tenant_id=harness.tenant_a_id,
                idempotency_key="wh-pay-a2",
                mode="live",
                amount=8000,
                currency="XOF",
                country="CI",
                status="FAILED",
                provider="sample_psp",
                provider_reference="ref_wh_a2",
            )
            pay_b1 = Payment(
                tenant_id=harness.tenant_b_id,
                idempotency_key="wh-pay-b1",
                mode="live",
                amount=40000,
                currency="XOF",
                country="BJ",
                status="SUCCEEDED",
                provider="sample_psp",
                provider_reference="ref_wh_b1",
            )
            db.add_all([pay_a1, pay_a2, pay_b1])
            await db.flush()

            d1 = WebhookDelivery(
                tenant_id=harness.tenant_a_id,
                payment_id=pay_a1.id,
                event_type="payment.succeeded",
                payload={"payment_id": str(pay_a1.id), "status": "SUCCEEDED"},
                status="DELIVERED",
                attempts=1,
                last_http_status=200,
                created_at=base_time,
            )
            d2 = WebhookDelivery(
                tenant_id=harness.tenant_a_id,
                payment_id=pay_a2.id,
                event_type="payment.failed",
                payload={"payment_id": str(pay_a2.id), "status": "FAILED"},
                status="DEAD_LETTER",
                attempts=5,
                last_http_status=503,
                created_at=base_time + timedelta(minutes=2),
            )
            d3 = WebhookDelivery(
                tenant_id=harness.tenant_a_id,
                payment_id=pay_a1.id,
                event_type="payment.refunded",
                payload={"payment_id": str(pay_a1.id), "status": "REFUNDED"},
                status="QUEUED",
                attempts=0,
                created_at=base_time + timedelta(minutes=4),
            )
            d_other_tenant = WebhookDelivery(
                tenant_id=harness.tenant_b_id,
                payment_id=pay_b1.id,
                event_type="payment.succeeded",
                payload={"payment_id": str(pay_b1.id), "status": "SUCCEEDED"},
                status="DELIVERED",
                attempts=1,
                last_http_status=200,
                created_at=base_time + timedelta(minutes=6),
            )
            db.add_all([d1, d2, d3, d_other_tenant])
            await db.commit()
            d1_id, d2_id, d3_id = str(d1.id), str(d2.id), str(d3.id)
            d_other_id = str(d_other_tenant.id)
            pay_a1_id = str(pay_a1.id)

        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers_a = {"Authorization": f"Bearer {harness.api_key_a}"}

            # Listing complet : ordre created_at décroissant + isolation tenant + zéro secret
            res = await client.get("/v1/admin/webhooks", headers=headers_a)
            assert res.status_code == 200
            body = res.json()
            assert body["total"] == 3
            assert body["offset"] == 0
            assert 1 <= body["limit"] <= 100
            returned_ids = [item["id"] for item in body["items"]]
            assert returned_ids == [d3_id, d2_id, d1_id]
            assert d_other_id not in returned_ids

            raw_text = res.text
            assert harness.webhook_secret_a not in raw_text
            assert harness.provider_secret_a not in raw_text
            assert harness.api_key_a not in raw_text
            assert "webhook_secret_enc" not in raw_text
            assert "encrypted_credentials" not in raw_text

            # Pagination stricte limit / offset
            res_page = await client.get("/v1/admin/webhooks?limit=2&offset=1", headers=headers_a)
            assert res_page.status_code == 200
            page_body = res_page.json()
            assert page_body["total"] == 3
            assert page_body["limit"] == 2
            assert page_body["offset"] == 1
            assert [item["id"] for item in page_body["items"]] == [d2_id, d1_id]

            # Filtres status, event_type, payment_id
            res_status = await client.get("/v1/admin/webhooks?status=DEAD_LETTER", headers=headers_a)
            assert res_status.status_code == 200
            assert [item["id"] for item in res_status.json()["items"]] == [d2_id]

            res_event = await client.get("/v1/admin/webhooks?event_type=payment.refunded", headers=headers_a)
            assert res_event.status_code == 200
            assert [item["id"] for item in res_event.json()["items"]] == [d3_id]

            res_payment = await client.get(f"/v1/admin/webhooks?payment_id={pay_a1_id}", headers=headers_a)
            assert res_payment.status_code == 200
            assert res_payment.json()["total"] == 2
            assert [item["id"] for item in res_payment.json()["items"]] == [d3_id, d1_id]

            # Validation stricte des bornes limit (1..100) et offset (>= 0)
            assert (await client.get("/v1/admin/webhooks?limit=0", headers=headers_a)).status_code == 422
            assert (await client.get("/v1/admin/webhooks?limit=101", headers=headers_a)).status_code == 422
            assert (await client.get("/v1/admin/webhooks?offset=-1", headers=headers_a)).status_code == 422
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_s01_cross_tenant_idor_rejected_on_all_payment_and_webhook_endpoints(tmp_path: Path) -> None:
    """@brief Vérifie S-01 : Tenant B ne peut ni lire, rembourser, rejouer ou lister les ressources A."""
    harness = await _build_harness(tmp_path)

    try:
        async with harness.session_factory() as db:
            payment_a = Payment(
                tenant_id=harness.tenant_a_id,
                idempotency_key="s01-tenant-a-pay",
                mode="live",
                amount=35000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                status="SUCCEEDED",
                provider="sample_psp",
                provider_reference="ref_s01_a",
            )
            db.add(payment_a)
            await db.flush()

            delivery_a = WebhookDelivery(
                tenant_id=harness.tenant_a_id,
                payment_id=payment_a.id,
                event_type="payment.succeeded",
                payload={"payment_id": str(payment_a.id), "status": "SUCCEEDED"},
                status="DEAD_LETTER",
                attempts=5,
                last_http_status=500,
            )
            db.add(delivery_a)
            await db.commit()
            payment_a_id = payment_a.id
            delivery_a_id = delivery_a.id

        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers_b = {"Authorization": f"Bearer {harness.api_key_b}"}

            # 1. GET /v1/payments/{id_A} -> 404
            res_get = await client.get(f"/v1/payments/{payment_a_id}", headers=headers_b)
            assert res_get.status_code == 404

            # 2. POST /v1/payments/{id_A}/refund -> 404
            res_refund = await client.post(
                f"/v1/payments/{payment_a_id}/refund",
                headers={**headers_b, "Idempotency-Key": "idor-refund-attempt"},
                json={"reason": "tentative_idor"},
            )
            assert res_refund.status_code == 404

            # 3. POST /v1/admin/webhooks/{delivery_A}/replay -> 404
            res_replay = await client.post(
                f"/v1/admin/webhooks/{delivery_a_id}/replay",
                headers=headers_b,
            )
            assert res_replay.status_code == 404

            # 4. GET /v1/admin/payments -> 200 mais 0 fuite des paiements du Tenant A
            res_list_pay = await client.get("/v1/admin/payments", headers=headers_b)
            assert res_list_pay.status_code == 200
            assert res_list_pay.json()["total"] == 0
            assert res_list_pay.json()["items"] == []
            assert str(payment_a_id) not in res_list_pay.text

            # 5. GET /v1/admin/webhooks -> 200 mais 0 fuite des webhooks du Tenant A
            res_list_wh = await client.get("/v1/admin/webhooks", headers=headers_b)
            assert res_list_wh.status_code == 200
            assert res_list_wh.json()["total"] == 0
            assert res_list_wh.json()["items"] == []
            assert str(delivery_a_id) not in res_list_wh.text

        # Vérifier en base qu'aucun effet de bord n'a touché les ressources du Tenant A
        async with harness.session_factory() as verify_db:
            persisted_pay = await verify_db.get(Payment, payment_a_id)
            persisted_del = await verify_db.get(WebhookDelivery, delivery_a_id)
            assert persisted_pay is not None and persisted_pay.status == "SUCCEEDED"
            assert persisted_del is not None and persisted_del.status == "DEAD_LETTER"
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_s02_concurrent_idempotency_ten_requests_single_payment_and_409_conflict(tmp_path: Path) -> None:
    """@brief Vérifie S-02 : 10 requêtes simultanées -> 1 seule ligne, 0 erreur 500, puis 409."""
    harness = await _build_harness(tmp_path)
    idem_key = "s02-concurrent-order-42"
    payload: dict[str, Any] = {
        "amount": 15000,
        "currency": "XOF",
        "country": "BJ",
        "payment_method": "mobile_money",
        "description": "Commande concurrente S-02",
        "return_url": "https://merchant.example.com/return",
    }

    try:
        # En SQLite, `UPDATE api_keys.last_used_at` dans `get_authenticated_context` sérialiserait
        # artificiellement les requêtes avant le SELECT d'idempotence. Ce stub en lecture seule
        # reproduit fidèlement la concurrence MVCC PostgreSQL sur `POST /v1/payments`.
        auth_ctx = AuthenticatedContext(
            tenant_id=harness.tenant_a_id,
            api_key_id=uuid.uuid4(),
            mode="live",
        )
        harness.app.dependency_overrides[get_authenticated_context] = lambda: auth_ctx

        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {
                "Authorization": f"Bearer {harness.api_key_a}",
                "Idempotency-Key": idem_key,
            }

            async def _send_create() -> httpx.Response:
                return await client.post("/v1/payments", headers=headers, json=payload)

            responses = await asyncio.gather(*[_send_create() for _ in range(10)])

            status_codes = [resp.status_code for resp in responses]
            assert all(code in {200, 201} for code in status_codes), (
                f"Erreurs détectées sous concurrence S-02 : {status_codes}"
            )
            returned_ids = {resp.json()["id"] for resp in responses}
            assert len(returned_ids) == 1

            # Vérifier exactement 1 seule ligne en base de données
            async with harness.session_factory() as verify_db:
                count_stmt = select(func.count(Payment.id)).where(
                    Payment.tenant_id == harness.tenant_a_id,
                    Payment.idempotency_key == idem_key,
                )
                row_count = (await verify_db.execute(count_stmt)).scalar_one()
                assert row_count == 1

            # Appel suivant avec même Idempotency-Key et montant différent -> HTTP 409 Conflict
            conflict_res = await client.post(
                "/v1/payments",
                headers=headers,
                json={**payload, "amount": 25000},
            )
            assert conflict_res.status_code == 409
            assert conflict_res.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()
