"""@brief Tests de contrat TDD (RED) pour le connecteur OSS KKiaPay."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
from collections.abc import AsyncGenerator, Callable
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.application.plugin_loader import ProviderRegistry, parse_manifest_file
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.domain.ports import BasePaymentProvider
from app.infrastructure.config import Settings
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.main import create_app
from app.infrastructure.persistence.database import Base, get_db
from app.infrastructure.persistence.models import Payment, ProviderConfig, Tenant, WebhookDelivery
from app.infrastructure.resilience.stores import InMemoryCircuitStore, InMemoryTokenCache
from app.infrastructure.security.crypto import AesGcmSecretCipher
from app.infrastructure.security.rate_limit import InMemoryRateLimiter
from tests.contract_suite import assert_provider_contract

KKIAPAY_DIR = Path(__file__).resolve().parents[1]
SANDBOX_BASE_URL = "https://api-sandbox.kkiapay.me"
LIVE_BASE_URL = "https://api.kkiapay.me"


def _sample_credentials() -> dict[str, str]:
    """@brief Retourne un jeu d'identifiants KKiaPay factices pour les tests.

    @return Dictionnaire contenant `public_key`, `private_key`, `secret_key` et `webhook_secret`.
    """
    return {
        "public_key": "pk_sandbox_kk_demo_public_001",
        "private_key": "priv_sandbox_kk_demo_private_001",
        "secret_key": "sec_sandbox_kk_demo_server_001",
        "webhook_secret": "whsec_kk_demo_webhook_001",
    }


def _checkout_signing_material() -> str:
    """@brief Retourne une clé HMAC factice d'au moins 32 octets pour signer l'URL checkout."""
    return "test_kkiapay_checkout_signing_material_32bytes"


def _load_kkiapay_provider(http_client: httpx.AsyncClient, **extra_deps: Any) -> BasePaymentProvider:
    """@brief Charge dynamiquement `kkiapay/manifest.yaml` et `kkiapay/adapter.py`.

    @param http_client Client HTTP asynchrone `httpx` injecté dans le connecteur.
    @param extra_deps Dépendances additionnelles (`checkout_url_builder`, etc.).
    @return Instance de connecteur KKiaPay implémentant `BasePaymentProvider`.
    @throws AssertionError Si `manifest.yaml`, `adapter.py` ou `create_adapter` est absent.
    """
    manifest_path = KKIAPAY_DIR / "manifest.yaml"
    adapter_path = KKIAPAY_DIR / "adapter.py"

    assert manifest_path.is_file(), f"Manifest manquant pour KKiaPay : {manifest_path}"
    assert adapter_path.is_file(), f"Adapter manquant pour KKiaPay : {adapter_path}"

    manifest = parse_manifest_file(manifest_path)
    spec = importlib.util.spec_from_file_location("payswitch_connector_kkiapay_test", adapter_path)
    assert spec is not None and spec.loader is not None, f"Module KKiaPay introuvable : {adapter_path}"

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    factory = getattr(module, "create_adapter", None)
    assert callable(factory), "Le fichier kkiapay/adapter.py doit exposer create_adapter(manifest, **deps)."
    typed_factory = cast(Callable[..., BasePaymentProvider], factory)
    return typed_factory(manifest=manifest, http_client=http_client, **extra_deps)


async def test_kkiapay_manifest_and_oss_contract() -> None:
    """@brief Vérifie les métadonnées KKiaPay et la conformité à la frontière Open-Core."""
    async with httpx.AsyncClient() as http_client:
        provider = _load_kkiapay_provider(http_client)
        assert provider.manifest.slug == "kkiapay"
        assert provider.manifest.supports_refund is True
        assert getattr(provider.manifest, "requires_webhook_verification", None) is True
        assert "XOF" in provider.manifest.currencies
        assert_provider_contract(provider)


async def test_kkiapay_create_payment_generates_signed_checkout_without_private_keys() -> None:
    """@brief Vérifie `checkout_url` signé `/v1/checkout/kkiapay/ps_ck_...` et l'absence de secrets privés."""
    creds = _sample_credentials()
    extra_deps: dict[str, Any] = {
        "checkout_base_url": "https://pay.example.test",
        "checkout_signing_secret": _checkout_signing_material(),
    }

    async with httpx.AsyncClient() as http_client:
        provider = _load_kkiapay_provider(http_client, **extra_deps)
        result = await provider.create_payment(
            creds,
            "test",
            amount=15000,
            currency="XOF",
            country="BJ",
            description="Commande Cotonou",
            return_url="https://merchant.example.com/return",
            cancel_url="https://merchant.example.com/cancel",
            customer={
                "email": "amina@example.com",
                "phone": "+2290197000000",
                "first_name": "Amina",
                "last_name": "Kone",
            },
            idempotency_key="idem_kk_001",
            webhook_url="https://api.example.com/v1/webhooks/inbound/kkiapay",
            payment_method="mobile_money",
        )

        assert result.status == "PENDING"
        assert result.checkout_url is not None
        assert result.checkout_url.startswith("https://pay.example.test/v1/checkout/kkiapay/ps_ck_")
        assert len(result.provider_reference.strip()) > 0

        widget_params = result.raw_meta.get("widget_params")
        assert isinstance(widget_params, dict)
        assert widget_params.get("key") == creds["public_key"]
        assert widget_params.get("sandbox") is True
        assert widget_params.get("amount") == 15000
        assert widget_params.get("data") == result.provider_reference

        serialized_meta = json.dumps(result.raw_meta)
        for forbidden_key in ("private_key", "secret_key", "webhook_secret"):
            assert forbidden_key not in widget_params
            assert creds[forbidden_key] not in serialized_meta
            assert creds[forbidden_key] not in result.checkout_url


async def test_kkiapay_test_connection_status_codes() -> None:
    """@brief Vérifie `test_connection` (400/404 -> True, 401/403 -> False) et les en-têtes serveur."""
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True) as mock_router:
        sandbox_route = mock_router.post(f"{SANDBOX_BASE_URL}/api/v1/transactions/status").mock(
            side_effect=[
                httpx.Response(400, json={"message": "invalid transactionId"}),
                httpx.Response(404, json={"message": "not found"}),
                httpx.Response(401, json={"message": "unauthorized"}),
                httpx.Response(403, json={"message": "forbidden"}),
            ]
        )
        live_route = mock_router.post(f"{LIVE_BASE_URL}/api/v1/transactions/status").mock(
            return_value=httpx.Response(404, json={"message": "not found"})
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_kkiapay_provider(http_client)
            assert await provider.test_connection(creds, "test") is True
            assert await provider.test_connection(creds, "sandbox") is True
            assert await provider.test_connection(creds, "test") is False
            assert await provider.test_connection(creds, "test") is False
            assert await provider.test_connection(creds, "live") is True

            assert sandbox_route.call_count == 4
            assert live_route.called
            sent_headers = sandbox_route.calls[0].request.headers
            assert sent_headers.get("x-api-key") == creds["public_key"]
            assert sent_headers.get("x-private-key") == creds["private_key"]
            assert sent_headers.get("x-secret-key") == creds["secret_key"]


async def test_kkiapay_get_payment_status_and_refund_revert() -> None:
    """@brief Vérifie le mapping `/transactions/status` et `refund_payment` via `/transactions/revert`."""
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True) as mock_router:
        mock_router.post(f"{SANDBOX_BASE_URL}/api/v1/transactions/status").mock(
            side_effect=[
                httpx.Response(200, json={"status": "SUCCESS"}),
                httpx.Response(200, json={"status": "FAILED"}),
                httpx.Response(200, json={"status": "PENDING"}),
                httpx.Response(200, json={"status": "REVERTED"}),
            ]
        )
        mock_router.post(f"{SANDBOX_BASE_URL}/api/v1/transactions/revert").mock(
            side_effect=[
                httpx.Response(200, json={"status": "REVERTED"}),
                httpx.Response(400, json={"status": False, "message": "already reverted"}),
            ]
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_kkiapay_provider(http_client)
            assert await provider.get_payment_status(creds, "sandbox", "erjEU5P9o") == "SUCCEEDED"
            assert await provider.get_payment_status(creds, "sandbox", "erjEU5P9o") == "FAILED"
            assert await provider.get_payment_status(creds, "sandbox", "erjEU5P9o") == "PENDING"
            assert await provider.get_payment_status(creds, "sandbox", "erjEU5P9o") == "REFUNDED"

            assert await provider.refund_payment(creds, "sandbox", "erjEU5P9o") is True
            assert await provider.refund_payment(creds, "sandbox", "erjEU5P9o") is False


async def test_kkiapay_webhook_secret_and_merchant_reference_resolution() -> None:
    """@brief Valide `x-kkiapay-secret`, `merchant_reference` (`partnerId`/`stateData`) et `webhooks.py`."""
    creds = _sample_credentials()
    payload_partner = {
        "transactionId": "erjEU5P9o",
        "partnerId": "kk_partner_ref_001",
        "event": "transaction.success",
        "isPaymentSucces": True,
        "amount": 15000,
        "fees": 300,
    }
    raw_partner = json.dumps(payload_partner, separators=(",", ":")).encode("utf-8")

    payload_state = {
        "transactionId": "kk_tx_999",
        "stateData": "kk_partner_ref_002",
        "event": "transaction.failed",
        "isPaymentSucces": False,
    }
    raw_state = json.dumps(payload_state, separators=(",", ":")).encode("utf-8")

    async with httpx.AsyncClient() as http_client:
        provider = _load_kkiapay_provider(http_client)

        ev1 = provider.verify_and_parse_webhook(
            creds,
            {"x-kkiapay-secret": creds["webhook_secret"]},
            raw_partner,
        )
        assert ev1.provider_reference == "erjEU5P9o"
        assert getattr(ev1, "merchant_reference", None) == "kk_partner_ref_001"
        assert ev1.new_status == "SUCCEEDED"
        assert ev1.provider_fee == 300
        assert ev1.net_amount == 14700

        ev2 = provider.verify_and_parse_webhook(
            creds,
            {"X-Kkiapay-Secret": creds["webhook_secret"]},
            raw_state,
        )
        assert ev2.provider_reference == "kk_tx_999"
        assert getattr(ev2, "merchant_reference", None) == "kk_partner_ref_002"
        assert ev2.new_status == "FAILED"

        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(creds, {}, raw_partner)
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(creds, {"x-kkiapay-secret": "wrong_secret"}, raw_partner)

    # Vérification bout-en-bout via webhooks.py (résolution partner_ref -> transactionId + vérif serveur)
    settings = Settings(
        app_env="test",
        deployment_mode="solo",
        master_encryption_key=base64.b64encode(os.urandom(32)).decode("ascii"),
        ip_hash_salt="test_ip_salt_kkiapay_123456",
        admin_session_secret=base64.b64encode(os.urandom(32)).decode("ascii"),
        entropy_external_enabled=False,
    )
    shared_http = httpx.AsyncClient()
    kk_provider = _load_kkiapay_provider(shared_http)
    registry = ProviderRegistry()
    registry.register(kk_provider)
    cipher = AesGcmSecretCipher(settings=settings)
    circuit_store = InMemoryCircuitStore()
    container = RuntimeContainer(
        settings=settings,
        http_client=shared_http,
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
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as seed_db:
        tenant = Tenant(
            name="Boutique KKiaPay",
            slug="boutique-kkiapay",
            webhook_url="https://merchant.example.com/webhooks",
        )
        seed_db.add(tenant)
        await seed_db.flush()

        blob, key_version = cipher.encrypt(creds, tenant_id=tenant.id, provider="kkiapay")
        seed_db.add(
            ProviderConfig(
                tenant_id=tenant.id,
                provider="kkiapay",
                mode="test",
                encrypted_credentials=blob,
                key_version=key_version,
                masked_hint="****001",
                priority=1,
                supported_countries=["BJ", "TG"],
                is_active=True,
            )
        )
        payment = Payment(
            tenant_id=tenant.id,
            idempotency_key="idem_wh_kk_001",
            mode="test",
            amount=15000,
            currency="XOF",
            country="BJ",
            payment_method="mobile_money",
            status="PENDING",
            provider="kkiapay",
            provider_reference="kk_partner_ref_001",
        )
        seed_db.add(payment)
        await seed_db.commit()
        tenant_id = tenant.id
        payment_id = payment.id

    app = create_app(container=container, settings=settings, enable_background_workers=False)

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            status_route = mock_router.post(f"{SANDBOX_BASE_URL}/api/v1/transactions/status").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "status": "SUCCESS",
                        "amount": 15000,
                        "currency": "XOF",
                        "partnerId": "kk_partner_ref_001",
                    },
                )
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                resp = await client.post(
                    f"/v1/webhooks/inbound/kkiapay/{tenant_id}",
                    content=raw_partner,
                    headers={
                        "Content-Type": "application/json",
                        "x-kkiapay-secret": creds["webhook_secret"],
                    },
                )
                assert resp.status_code == 200
                assert status_route.call_count == 1

        async with factory() as verify_db:
            updated = (await verify_db.execute(select(Payment).where(Payment.id == payment_id))).scalar_one()
            assert updated.status == "SUCCEEDED"
            assert updated.provider_reference == "erjEU5P9o"

            deliveries = (
                await verify_db.execute(
                    select(WebhookDelivery).where(WebhookDelivery.payment_id == payment_id)
                )
            ).scalars().all()
            assert len(deliveries) == 1
    finally:
        await shared_http.aclose()
        await engine.dispose()
