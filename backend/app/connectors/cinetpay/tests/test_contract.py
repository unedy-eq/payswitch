"""@brief Tests de contrat TDD (RED) pour le connecteur OSS CinetPay v2."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import os
import urllib.parse
from collections.abc import AsyncGenerator, Callable
from pathlib import Path
from typing import cast

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.application.plugin_loader import ProviderRegistry, parse_manifest_file
from app.domain import entities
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

CINETPAY_DIR = Path(__file__).resolve().parents[1]
CINETPAY_BASE_URL = "https://api-checkout.cinetpay.com/v2"

CINETPAY_CANONICAL_FIELDS: tuple[str, ...] = (
    "cpm_site_id",
    "cpm_trans_id",
    "cpm_trans_date",
    "cpm_amount",
    "cpm_currency",
    "signature",
    "payment_method",
    "cel_phone_num",
    "cpm_phone_prefixe",
    "cpm_language",
    "cpm_version",
    "cpm_payment_config",
    "cpm_page_action",
    "cpm_custom",
    "cpm_designation",
    "cpm_error_message",
)


def _sample_credentials() -> dict[str, str]:
    """@brief Retourne un jeu d'identifiants CinetPay v2 factices pour les tests.

    @return Dictionnaire contenant `apikey`, `site_id` et `secret_key`.
    """
    return {
        "apikey": "cp_apikey_demo_001",
        "site_id": "5871234",
        "secret_key": "cp_hmac_key_demo_001",
    }


def _build_cinetpay_ipn(
    fields: dict[str, str],
    signing_key: str,
) -> tuple[bytes, dict[str, str]]:
    """@brief Construit un corps `form-urlencoded` et son en-tête `x-token` HMAC-SHA256 sur 16 champs.

    @param fields Dictionnaire des champs IPN CinetPay v2.
    @param signing_key Clé secrète CinetPay utilisée pour le HMAC-SHA256.
    @return Couple `(raw_body, headers)` prêt pour `verify_and_parse_webhook` ou une requête HTTP.
    """
    ordered_items = [(field_name, fields.get(field_name, "")) for field_name in CINETPAY_CANONICAL_FIELDS]
    canonical = "".join(value for _, value in ordered_items)
    digest = hmac.new(signing_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    raw_body = urllib.parse.urlencode(ordered_items).encode("utf-8")
    return raw_body, {
        "Content-Type": "application/x-www-form-urlencoded",
        "x-token": digest,
    }


def _load_cinetpay_provider(http_client: httpx.AsyncClient) -> BasePaymentProvider:
    """@brief Charge dynamiquement `cinetpay/manifest.yaml` et `cinetpay/adapter.py`.

    @param http_client Client HTTP asynchrone `httpx` injecté dans le connecteur.
    @return Instance de connecteur CinetPay implémentant `BasePaymentProvider`.
    @throws AssertionError Si `manifest.yaml`, `adapter.py` ou `create_adapter` est absent.
    """
    manifest_path = CINETPAY_DIR / "manifest.yaml"
    adapter_path = CINETPAY_DIR / "adapter.py"

    assert manifest_path.is_file(), f"Manifest manquant pour CinetPay : {manifest_path}"
    assert adapter_path.is_file(), f"Adapter manquant pour CinetPay : {adapter_path}"

    manifest = parse_manifest_file(manifest_path)
    spec = importlib.util.spec_from_file_location("payswitch_connector_cinetpay_test", adapter_path)
    assert spec is not None and spec.loader is not None, f"Module CinetPay introuvable : {adapter_path}"

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    factory = getattr(module, "create_adapter", None)
    assert callable(factory), "Le fichier cinetpay/adapter.py doit exposer create_adapter(manifest, **deps)."
    typed_factory = cast(Callable[..., BasePaymentProvider], factory)
    return typed_factory(manifest=manifest, http_client=http_client)


async def test_cinetpay_manifest_and_oss_contract() -> None:
    """@brief Vérifie les métadonnées CinetPay (`requires_webhook_verification=True`) et la frontière OSS."""
    async with httpx.AsyncClient() as http_client:
        provider = _load_cinetpay_provider(http_client)
        assert provider.manifest.slug == "cinetpay"
        assert provider.manifest.supports_refund is False
        assert provider.manifest.requires_polling_fallback is True
        assert getattr(provider.manifest, "requires_webhook_verification", None) is True
        assert "XOF" in provider.manifest.currencies
        assert "XAF" in provider.manifest.currencies
        assert_provider_contract(provider)


async def test_cinetpay_rejects_invalid_xof_and_xaf_amounts_before_network() -> None:
    """@brief Rejette tout montant XOF/XAF inférieur à 100 ou non multiple de 5 sans appel HTTP."""
    creds = _sample_credentials()
    invalid_cases = [("XOF", 50), ("XOF", 99), ("XOF", 102), ("XAF", 80), ("XAF", 103)]

    with respx.mock(assert_all_called=True):
        async with httpx.AsyncClient() as http_client:
            provider = _load_cinetpay_provider(http_client)
            for curr, bad_amount in invalid_cases:
                with pytest.raises(ValueError):
                    await provider.create_payment(
                        creds,
                        "test",
                        amount=bad_amount,
                        currency=curr,
                        country="BJ" if curr == "XOF" else "CM",
                        description="Test montant invalide CinetPay",
                        return_url="https://merchant.example.com/return",
                        cancel_url="https://merchant.example.com/cancel",
                        customer={"email": "client@example.com"},
                        idempotency_key=f"idem_bad_{curr}_{bad_amount}",
                        webhook_url="https://api.example.com/v1/webhooks/inbound/cinetpay",
                    )


async def test_cinetpay_test_connection_probes_payment_check() -> None:
    """@brief Vérifie `test_connection` sur `/v2/payment/check` (625/627 -> True, 623/401 -> False)."""
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True) as mock_router:
        route = mock_router.post(f"{CINETPAY_BASE_URL}/payment/check").mock(
            side_effect=[
                httpx.Response(200, json={"code": "625", "message": "TRANSACTION_NOT_FOUND"}),
                httpx.Response(200, json={"code": "627", "message": "TRANSACTION_NOT_FOUND"}),
                httpx.Response(200, json={"code": "623", "message": "INVALID_APIKEY"}),
                httpx.Response(401, json={"code": "600", "message": "UNAUTHORIZED"}),
            ]
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_cinetpay_provider(http_client)
            assert await provider.test_connection(creds, "test") is True
            assert await provider.test_connection(creds, "live") is True
            assert await provider.test_connection(creds, "test") is False
            assert await provider.test_connection(creds, "test") is False
            assert route.call_count == 4


async def test_cinetpay_create_payment_get_status_and_refund_false() -> None:
    """@brief Vérifie `POST /v2/payment` (`code=='201'`), le mapping `/v2/payment/check` et `refund_payment`."""
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True) as mock_router:
        create_route = mock_router.post(f"{CINETPAY_BASE_URL}/payment").mock(
            return_value=httpx.Response(
                200,
                json={
                    "code": "201",
                    "message": "CREATED",
                    "data": {
                        "payment_token": "cp_pay_tok_001",
                        "payment_url": "https://checkout.cinetpay.com/payment/cp_pay_tok_001",
                    },
                },
            )
        )
        check_route = mock_router.post(f"{CINETPAY_BASE_URL}/payment/check").mock(
            side_effect=[
                httpx.Response(200, json={"code": "00", "data": {"status": "ACCEPTED"}}),
                httpx.Response(200, json={"code": "00", "data": {"status": "REFUSED"}}),
                httpx.Response(200, json={"code": "00", "data": {"status": "EXPIRED"}}),
                httpx.Response(200, json={"code": "00", "data": {"status": "PENDING"}}),
            ]
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_cinetpay_provider(http_client)
            result = await provider.create_payment(
                creds,
                "test",
                amount=15000,
                currency="XOF",
                country="CI",
                description="Commande Boutique Abidjan",
                return_url="https://merchant.example.com/return",
                cancel_url="https://merchant.example.com/cancel",
                customer={
                    "email": "amina@example.com",
                    "phone": "+2250700000000",
                    "first_name": "Amina",
                    "last_name": "Kone",
                },
                idempotency_key="idem_cinetpay_001",
                webhook_url="https://api.example.com/v1/webhooks/inbound/cinetpay",
                payment_method="mobile_money",
            )

            assert create_route.called
            assert result.checkout_url == "https://checkout.cinetpay.com/payment/cp_pay_tok_001"
            assert result.status == "PENDING"
            assert 0 < len(result.provider_reference) <= 64
            assert result.raw_meta.get("payment_token") == "cp_pay_tok_001"

            assert await provider.get_payment_status(creds, "test", result.provider_reference) == "SUCCEEDED"
            assert await provider.get_payment_status(creds, "test", result.provider_reference) == "FAILED"
            assert await provider.get_payment_status(creds, "test", result.provider_reference) == "EXPIRED"
            assert await provider.get_payment_status(creds, "test", result.provider_reference) == "PENDING"
            assert check_route.call_count == 4

            assert await provider.refund_payment(creds, "test", result.provider_reference, amount=15000) is False


async def test_cinetpay_webhook_x_token_16_fields_security() -> None:
    """@brief Valide `x-token` HMAC-SHA256 sur 16 champs canoniques, rejet `site_id`, octet ajouté et `PENDING`."""
    creds = _sample_credentials()
    base_fields = {
        "cpm_site_id": creds["site_id"],
        "cpm_trans_id": "ps_cp_ref_001",
        "cpm_trans_date": "2026-12-27 10:00:00",
        "cpm_amount": "15000",
        "cpm_currency": "XOF",
        "signature": "cp_internal_sig",
        "payment_method": "OM",
        "cel_phone_num": "0700000000",
        "cpm_phone_prefixe": "225",
        "cpm_language": "fr",
        "cpm_version": "V4",
        "cpm_payment_config": "SINGLE",
        "cpm_page_action": "PAYMENT",
        "cpm_custom": "meta_001",
        "cpm_designation": "Paiement test",
        "cpm_error_message": "SUCCES",
    }
    raw_body, valid_headers = _build_cinetpay_ipn(base_fields, creds["secret_key"])

    async with httpx.AsyncClient() as http_client:
        provider = _load_cinetpay_provider(http_client)

        # Cas nominal : vérifie que le connecteur force new_status="PENDING" (zero-trust avant /payment/check)
        event = provider.verify_and_parse_webhook(creds, valid_headers, raw_body)
        assert event.provider_reference == "ps_cp_ref_001"
        assert event.new_status == "PENDING"
        assert event.event_type == "payment.notification_received"

        # En-tête x-token absent
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(creds, {}, raw_body)

        # En-tête x-token forgé
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(creds, {"x-token": "f" * 64}, raw_body)

        # Octet ajouté à la fin de raw_body (modifie cpm_error_message sans strip)
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(creds, valid_headers, raw_body + b" ")

        # cpm_site_id différent même avec un x-token recalculé avec la clé du marchand
        wrong_site_fields = dict(base_fields, cpm_site_id="9999999")
        wrong_body, wrong_headers = _build_cinetpay_ipn(wrong_site_fields, creds["secret_key"])
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(creds, wrong_headers, wrong_body)


async def test_cinetpay_webhooks_route_forces_server_verification_via_payment_check() -> None:
    """@brief Vérifie l'appel obligatoire à `get_payment_status` (`/v2/payment/check`) par `webhooks.py`."""
    creds = _sample_credentials()
    settings = Settings(
        app_env="test",
        deployment_mode="solo",
        master_encryption_key=base64.b64encode(os.urandom(32)).decode("ascii"),
        ip_hash_salt="test_ip_salt_cinetpay_123456",
        admin_session_secret=base64.b64encode(os.urandom(32)).decode("ascii"),
        entropy_external_enabled=False,
    )

    shared_http = httpx.AsyncClient()
    provider = _load_cinetpay_provider(shared_http)
    registry = ProviderRegistry()
    registry.register(provider)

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
            name="Boutique CinetPay",
            slug="boutique-cinetpay",
            webhook_url="https://merchant.example.com/webhooks",
        )
        seed_db.add(tenant)
        await seed_db.flush()

        blob, key_version = cipher.encrypt(creds, tenant_id=tenant.id, provider="cinetpay")
        seed_db.add(
            ProviderConfig(
                tenant_id=tenant.id,
                provider="cinetpay",
                mode="test",
                encrypted_credentials=blob,
                key_version=key_version,
                masked_hint="****001",
                priority=1,
                supported_countries=["CI", "BJ"],
                is_active=True,
            )
        )
        payment = Payment(
            tenant_id=tenant.id,
            idempotency_key="idem_wh_cp_001",
            mode="test",
            amount=15000,
            currency="XOF",
            country="CI",
            payment_method="mobile_money",
            status="PENDING",
            provider="cinetpay",
            provider_reference="ps_cp_wh_001",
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

    ipn_fields = {
        "cpm_site_id": creds["site_id"],
        "cpm_trans_id": "ps_cp_wh_001",
        "cpm_trans_date": "2026-12-27 10:05:00",
        "cpm_amount": "15000",
        "cpm_currency": "XOF",
        "signature": "cp_sig",
        "payment_method": "OM",
        "cel_phone_num": "0700000000",
        "cpm_phone_prefixe": "225",
        "cpm_language": "fr",
        "cpm_version": "V4",
        "cpm_payment_config": "SINGLE",
        "cpm_page_action": "PAYMENT",
        "cpm_custom": "",
        "cpm_designation": "Test",
        "cpm_error_message": "SUCCES",
    }
    raw_body, headers = _build_cinetpay_ipn(ipn_fields, creds["secret_key"])

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            verify_route = mock_router.post(f"{CINETPAY_BASE_URL}/payment/check").mock(
                return_value=httpx.Response(200, json={"code": "00", "data": {"status": "ACCEPTED"}})
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                response = await client.post(
                    f"/v1/webhooks/inbound/cinetpay/{tenant_id}",
                    content=raw_body,
                    headers=headers,
                )
                assert response.status_code == 200
                assert verify_route.call_count == 1

        async with factory() as verify_db:
            updated = (await verify_db.execute(select(Payment).where(Payment.id == payment_id))).scalar_one()
            assert updated.status == "SUCCEEDED"

            deliveries = (
                await verify_db.execute(
                    select(WebhookDelivery).where(WebhookDelivery.payment_id == payment_id)
                )
            ).scalars().all()
            assert len(deliveries) == 1
    finally:
        await shared_http.aclose()
        await engine.dispose()


async def test_cinetpay_quota_codes_642_807_808_809_vs_641_600_exclusions() -> None:
    """@brief Vérifie `ProviderQuotaExceededError` sur codes 642/807/808/809 vs exclusions 641/600."""
    quota_exc_cls = getattr(entities, "ProviderQuotaExceededError", None)
    assert isinstance(quota_exc_cls, type) and issubclass(quota_exc_cls, Exception), (
        "ProviderQuotaExceededError doit être défini dans app.domain.entities."
    )
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True) as mock_router:
        mock_router.post(f"{CINETPAY_BASE_URL}/payment").mock(
            side_effect=[
                httpx.Response(200, json={"code": "642", "message": "ERROR_AMOUNT_TOO_HIGH"}),
                httpx.Response(200, json={"code": "807", "message": "Plafond journalier dépassé"}),
                httpx.Response(200, json={"code": "808", "message": "Plafond mensuel dépassé"}),
                httpx.Response(200, json={"code": "809", "message": "Solde maximum dépassé"}),
                httpx.Response(200, json={"code": "641", "message": "ERROR_AMOUNT_TOO_LOW"}),
                httpx.Response(200, json={"code": "600", "message": "INVALID_APIKEY"}),
            ]
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_cinetpay_provider(http_client)
            for idx, expected_code in enumerate(("642", "807", "808", "809")):
                with pytest.raises(quota_exc_cls) as exc_info:
                    await provider.create_payment(
                        creds,
                        "test",
                        amount=50000,
                        currency="XOF",
                        country="CI",
                        description="Test quota CinetPay",
                        return_url="https://merchant.example.com/return",
                        cancel_url=None,
                        customer={"email": "client@example.com"},
                        idempotency_key=f"idem_cp_contract_q_{idx}",
                        webhook_url="https://api.example.com/v1/webhooks/cinetpay",
                    )
                assert getattr(exc_info.value, "code", None) == expected_code

            for idx in range(2):
                with pytest.raises(RuntimeError) as err_info:
                    await provider.create_payment(
                        creds,
                        "test",
                        amount=50000,
                        currency="XOF",
                        country="CI",
                        description="Test exclusion CinetPay",
                        return_url="https://merchant.example.com/return",
                        cancel_url=None,
                        customer={"email": "client@example.com"},
                        idempotency_key=f"idem_cp_contract_excl_{idx}",
                        webhook_url="https://api.example.com/v1/webhooks/cinetpay",
                    )
                assert not isinstance(err_info.value, quota_exc_cls)
