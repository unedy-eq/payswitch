"""@brief Tests TDD (RED) de sécurité pour `checkout_token.py` et `/v1/checkout/kkiapay/*`."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib
import importlib.util
import json
import os
import re
import time
import uuid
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
from app.infrastructure.security.session import create_admin_session_token

KKIAPAY_DIR = Path(__file__).resolve().parents[1] / "app" / "connectors" / "kkiapay"
FEDAPAY_DIR = Path(__file__).resolve().parents[1] / "app" / "connectors" / "fedapay"
KKIAPAY_SANDBOX_URL = "https://api-sandbox.kkiapay.me"


def _kkiapay_creds() -> dict[str, str]:
    """@brief Retourne un jeu complet de clés KKiaPay de test."""
    return {
        "public_key": "pk_sandbox_kk_checkout_pub_001",
        "private_key": "priv_sandbox_kk_checkout_secret_001",
        "secret_key": "sec_sandbox_kk_checkout_server_001",
        "webhook_secret": "whsec_kk_checkout_hook_001",
    }


def _b64url_decode_json(segment: str) -> dict[str, Any]:
    """@brief Décode le segment base64url d'un jeton `ps_ck_` en dictionnaire JSON."""
    padding = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    data = json.loads(raw.decode("utf-8"))
    assert isinstance(data, dict)
    return data


def _load_fedapay_adapter(http_client: httpx.AsyncClient) -> BasePaymentProvider:
    """@brief Charge l'adaptateur FedaPay pour le test d'isolation webhook test/live."""
    manifest = parse_manifest_file(FEDAPAY_DIR / "manifest.yaml")
    spec = importlib.util.spec_from_file_location("payswitch_connector_fedapay_iso", FEDAPAY_DIR / "adapter.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    factory_fn = cast(Callable[..., BasePaymentProvider], module.create_adapter)
    return factory_fn(manifest=manifest, http_client=http_client)


def _try_load_kkiapay_registry(http_client: httpx.AsyncClient) -> ProviderRegistry:
    """@brief Charge le connecteur `kkiapay` s'il existe déjà dans `app/connectors/kkiapay`."""
    registry = ProviderRegistry()
    manifest_path = KKIAPAY_DIR / "manifest.yaml"
    adapter_path = KKIAPAY_DIR / "adapter.py"
    if manifest_path.is_file() and adapter_path.is_file():
        manifest = parse_manifest_file(manifest_path)
        spec = importlib.util.spec_from_file_location("payswitch_connector_kkiapay_sec", adapter_path)
        if spec is not None and spec.loader is not None:
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            factory = getattr(module, "create_adapter", None)
            if callable(factory):
                typed_factory = cast(Callable[..., BasePaymentProvider], factory)
                registry.register(typed_factory(manifest=manifest, http_client=http_client))
    return registry


async def _setup_checkout_app() -> tuple[
    Any,
    RuntimeContainer,
    Settings,
    async_sessionmaker[AsyncSession],
    Any,
    uuid.UUID,
    str,
]:
    """@brief Prépare une application FastAPI et une base SQLite pour tester le checkout KKiaPay."""
    settings = Settings(
        app_env="test",
        app_base_url="https://pay.example.test",
        deployment_mode="solo",
        master_encryption_key=base64.b64encode(os.urandom(32)).decode("ascii"),
        ip_hash_salt="test_ip_salt_checkout_123456",
        admin_session_secret="test_admin_secret_checkout_1234567890_min32",
        entropy_external_enabled=False,
    )
    shared_http = httpx.AsyncClient()
    registry = _try_load_kkiapay_registry(shared_http)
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

    partner_ref = "kk_partner_checkout_001"
    async with factory() as seed_db:
        tenant = Tenant(
            name="Boutique Checkout",
            slug="boutique-checkout",
            webhook_url="https://merchant.example.com/webhooks",
        )
        seed_db.add(tenant)
        await seed_db.flush()

        blob, key_version = cipher.encrypt(_kkiapay_creds(), tenant_id=tenant.id, provider="kkiapay")
        seed_db.add(
            ProviderConfig(
                tenant_id=tenant.id,
                provider="kkiapay",
                mode="test",
                encrypted_credentials=blob,
                key_version=key_version,
                masked_hint="****001",
                priority=1,
                supported_countries=["BJ"],
                is_active=True,
            )
        )
        seed_db.add(
            Payment(
                tenant_id=tenant.id,
                idempotency_key="idem_checkout_001",
                mode="test",
                amount=15000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                status="PENDING",
                provider="kkiapay",
                provider_reference=partner_ref,
            )
        )
        await seed_db.commit()
        tenant_id = tenant.id

    app = create_app(container=container, settings=settings, enable_background_workers=False)

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    return app, container, settings, factory, engine, tenant_id, partner_ref


def test_checkout_token_roundtrip_expiry_tamper_domain_separation_and_urls() -> None:
    """@brief Vérifie `checkout_token.py` : format `ps_ck_`, TTL, altération, séparation `ps_sess_` et HTTPS."""
    mod = importlib.import_module("app.infrastructure.security.checkout_token")
    create_checkout_token = mod.create_checkout_token
    verify_checkout_token = mod.verify_checkout_token

    tenant_id = uuid.uuid4()
    secret = "test_checkout_hmac_secret_32_bytes_minimum"

    token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref="kk_ref_123",
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url="https://merchant.example.com/return",
        cancel_url="https://merchant.example.com/cancel",
        secret=secret,
        ttl_seconds=900,
        require_https=True,
    )
    assert token.startswith("ps_ck_")

    # Inspection du payload JSON embarqué : zéro secret privé ni PII
    payload_b64 = token.removeprefix("ps_ck_").split(".")[0]
    raw_claims = _b64url_decode_json(payload_b64)
    assert raw_claims.get("v") == 1
    assert raw_claims.get("tid") == str(tenant_id)
    assert raw_claims.get("pid") == "kk_ref_123"
    assert raw_claims.get("amt") == 15000
    assert raw_claims.get("cur") == "XOF"
    assert raw_claims.get("sbx") is True
    for forbidden in ("private_key", "secret_key", "webhook_secret", "email", "phone", "name"):
        assert forbidden not in raw_claims

    claims = verify_checkout_token(token, secret=secret, require_https=True)
    assert claims.tenant_id == tenant_id
    assert claims.partner_ref == "kk_ref_123"
    assert claims.amount == 15000
    assert claims.currency == "XOF"
    assert claims.sandbox is True
    assert claims.return_url == "https://merchant.example.com/return"

    # Rejet d'un jeton de session Admin `ps_sess_` signé avec le même secret
    admin_token = create_admin_session_token(tenant_id=tenant_id, mode="test", secret=secret)
    with pytest.raises(ValueError):
        verify_checkout_token(admin_token, secret=secret, require_https=True)

    # Rejet d'un jeton altéré d'un caractère
    flipped = ("A" if token[-1] != "A" else "B")
    with pytest.raises(ValueError):
        verify_checkout_token(token[:-1] + flipped, secret=secret, require_https=True)

    # Rejet d'un jeton expiré
    expired_token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref="kk_ref_123",
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url="https://merchant.example.com/return",
        cancel_url=None,
        secret=secret,
        ttl_seconds=-5,
        require_https=True,
    )
    with pytest.raises(ValueError):
        verify_checkout_token(expired_token, secret=secret, require_https=True)

    # Rejet HTTP en production et javascript: dans tous les cas
    with pytest.raises(ValueError):
        create_checkout_token(
            tenant_id=tenant_id,
            partner_ref="kk_ref_123",
            amount=15000,
            currency="XOF",
            sandbox=False,
            return_url="http://merchant.example.com/return",
            cancel_url=None,
            secret=secret,
            require_https=True,
        )
    with pytest.raises(ValueError):
        create_checkout_token(
            tenant_id=tenant_id,
            partner_ref="kk_ref_123",
            amount=15000,
            currency="XOF",
            sandbox=True,
            return_url="javascript:alert(1)",
            cancel_url=None,
            secret=secret,
            require_https=False,
        )


async def test_get_kkiapay_checkout_page_csp_nonce_xss_and_no_private_secrets() -> None:
    """@brief Vérifie CSP avec nonce, absence de clés privées et échappement XSS sur GET checkout."""
    mod = importlib.import_module("app.infrastructure.security.checkout_token")
    create_checkout_token = mod.create_checkout_token

    app, container, settings, _factory, engine, tenant_id, partner_ref = await _setup_checkout_app()
    creds = _kkiapay_creds()

    xss_return_url = 'https://merchant.example.com/return?note="><script>alert(1)</script>'
    token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref=partner_ref,
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url=xss_return_url,
        cancel_url="https://merchant.example.com/cancel",
        secret=settings.admin_session_secret,
        ttl_seconds=900,
        require_https=False,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/v1/checkout/kkiapay/{token}")
            assert resp.status_code == 200
            assert "text/html" in resp.headers.get("content-type", "")

            csp = resp.headers.get("content-security-policy", "")
            assert "nonce-" in csp
            assert "https://cdn.kkiapay.me" in csp
            assert "'unsafe-eval'" not in csp
            assert "script-src *" not in csp

            nonce_match = re.search(r"'nonce-([^']+)'", csp)
            assert nonce_match is not None
            nonce_val = nonce_match.group(1)
            assert f'nonce="{nonce_val}"' in resp.text

            assert resp.headers.get("x-content-type-options") == "nosniff"
            assert resp.headers.get("x-frame-options") == "DENY"
            assert resp.headers.get("referrer-policy") == "no-referrer"
            assert resp.headers.get("cache-control") == "no-store"

            # Clé publique autorisée, aucun secret privé ne doit fuiter dans le HTML
            assert creds["public_key"] in resp.text
            for secret_field in ("private_key", "secret_key", "webhook_secret"):
                assert creds[secret_field] not in resp.text

            # Aucun vecteur XSS brut non échappé
            assert "<script>alert(1)</script>" not in resp.text
    finally:
        await container.http_client.aclose()
        await engine.dispose()


async def test_get_kkiapay_checkout_rejects_expired_tampered_and_session_tokens() -> None:
    """@brief Vérifie que GET `/v1/checkout/kkiapay/{token}` rejette jetons expirés, altérés et `ps_sess_`."""
    mod = importlib.import_module("app.infrastructure.security.checkout_token")
    create_checkout_token = mod.create_checkout_token

    app, container, settings, _factory, engine, tenant_id, partner_ref = await _setup_checkout_app()
    valid_token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref=partner_ref,
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url="https://merchant.example.com/return",
        cancel_url=None,
        secret=settings.admin_session_secret,
        ttl_seconds=900,
        require_https=False,
    )
    expired_token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref=partner_ref,
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url="https://merchant.example.com/return",
        cancel_url=None,
        secret=settings.admin_session_secret,
        ttl_seconds=-10,
        require_https=False,
    )
    tampered_token = valid_token[:-1] + ("A" if valid_token[-1] != "A" else "B")
    session_token = create_admin_session_token(
        tenant_id=tenant_id,
        mode="test",
        secret=settings.admin_session_secret,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            for bad_token in (expired_token, tampered_token, session_token, "invalid_prefix"):
                resp = await client.get(f"/v1/checkout/kkiapay/{bad_token}")
                assert resp.status_code in {400, 404}
                assert "priv_sandbox" not in resp.text
    finally:
        await container.http_client.aclose()
        await engine.dispose()


async def test_post_kkiapay_confirm_enforces_server_amount_and_status_verification() -> None:
    """@brief Vérifie que `/confirm` contrôle montant, devise et statut côté serveur KKiaPay."""
    mod = importlib.import_module("app.infrastructure.security.checkout_token")
    create_checkout_token = mod.create_checkout_token

    app, container, settings, factory, engine, tenant_id, partner_ref = await _setup_checkout_app()

    # Second paiement PENDING pour tester le rejet d'une fraude sur le montant
    fraud_partner_ref = "kk_partner_checkout_fraud_002"
    async with factory() as seed_db:
        seed_db.add(
            Payment(
                tenant_id=tenant_id,
                idempotency_key="idem_checkout_002",
                mode="test",
                amount=15000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                status="PENDING",
                provider="kkiapay",
                provider_reference=fraud_partner_ref,
            )
        )
        await seed_db.commit()

    valid_token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref=partner_ref,
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url="https://merchant.example.com/return",
        cancel_url=None,
        secret=settings.admin_session_secret,
        ttl_seconds=900,
        require_https=False,
    )
    fraud_token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref=fraud_partner_ref,
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url="https://merchant.example.com/return",
        cancel_url=None,
        secret=settings.admin_session_secret,
        ttl_seconds=900,
        require_https=False,
    )

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            mock_router.post(f"{KKIAPAY_SANDBOX_URL}/api/v1/transactions/status").mock(
                side_effect=[
                    # Appel 1 : montant frauduleux (100 XOF au lieu de 15000 XOF)
                    httpx.Response(
                        200,
                        json={
                            "status": "SUCCESS",
                            "amount": 100,
                            "currency": "XOF",
                            "partnerId": fraud_partner_ref,
                        },
                    ),
                    # Appel 2 : transaction légitime conforme
                    httpx.Response(
                        200,
                        json={
                            "status": "SUCCESS",
                            "amount": 15000,
                            "currency": "XOF",
                            "partnerId": partner_ref,
                        },
                    ),
                ]
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                fraud_resp = await client.post(
                    f"/v1/checkout/kkiapay/{fraud_token}/confirm",
                    json={"transaction_id": "kk_fraud_tx_100"},
                )
                assert fraud_resp.status_code in {400, 409, 422}

                ok_resp = await client.post(
                    f"/v1/checkout/kkiapay/{valid_token}/confirm",
                    json={"transaction_id": "kk_real_tx_15000"},
                )
                assert ok_resp.status_code == 200

        async with factory() as verify_db:
            fraud_pay = (
                await verify_db.execute(
                    select(Payment).where(Payment.provider_reference == fraud_partner_ref)
                )
            ).scalar_one()
            assert fraud_pay.status == "PENDING"

            ok_pay = (
                await verify_db.execute(
                    select(Payment).where(Payment.idempotency_key == "idem_checkout_001")
                )
            ).scalar_one()
            assert ok_pay.status == "SUCCEEDED"
            assert ok_pay.provider_reference == "kk_real_tx_15000"

            deliveries = (
                await verify_db.execute(
                    select(WebhookDelivery).where(WebhookDelivery.payment_id == ok_pay.id)
                )
            ).scalars().all()
            assert len(deliveries) == 1
    finally:
        await container.http_client.aclose()
        await engine.dispose()


async def test_kkiapay_webhook_rejects_amount_mismatch_100_vs_15000() -> None:
    """@brief Régression Red-Team #1 : un webhook KKiaPay valide ne peut valider 100 XOF pour 15000 XOF."""
    app, container, _settings, factory, engine, tenant_id, _partner_ref = await _setup_checkout_app()
    creds = _kkiapay_creds()
    mismatch_ref = "kk_partner_mismatch_001"

    async with factory() as seed_db:
        seed_db.add(
            Payment(
                tenant_id=tenant_id,
                idempotency_key="idem_wh_mismatch_001",
                mode="test",
                amount=15000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                status="PENDING",
                provider="kkiapay",
                provider_reference=mismatch_ref,
            )
        )
        await seed_db.commit()

    webhook_body = json.dumps(
        {
            "transactionId": "kk_tx_fraud_100",
            "partnerId": mismatch_ref,
            "event": "transaction.success",
            "isPaymentSucces": True,
            "amount": 100,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            mock_router.post(f"{KKIAPAY_SANDBOX_URL}/api/v1/transactions/status").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "status": "SUCCESS",
                        "amount": 100,
                        "currency": "XOF",
                        "partnerId": mismatch_ref,
                    },
                )
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                resp = await client.post(
                    f"/v1/webhooks/inbound/kkiapay/{tenant_id}",
                    content=webhook_body,
                    headers={
                        "Content-Type": "application/json",
                        "x-kkiapay-secret": creds["webhook_secret"],
                    },
                )
                assert resp.status_code in {400, 409, 422}

        async with factory() as verify_db:
            payment = (
                await verify_db.execute(
                    select(Payment).where(Payment.idempotency_key == "idem_wh_mismatch_001")
                )
            ).scalar_one()
            assert payment.status == "PENDING"
            assert payment.provider_reference == mismatch_ref

            deliveries = (
                await verify_db.execute(
                    select(WebhookDelivery).where(WebhookDelivery.payment_id == payment.id)
                )
            ).scalars().all()
            assert len(deliveries) == 0
    finally:
        await container.http_client.aclose()
        await engine.dispose()


async def test_kkiapay_confirm_rejects_missing_partner_id_and_transaction_replay() -> None:
    """@brief Régression Red-Team #2 : `/confirm` exige `partnerId`/`stateData` (422) et bloque le rejeu (409)."""
    mod = importlib.import_module("app.infrastructure.security.checkout_token")
    create_checkout_token = mod.create_checkout_token

    app, container, settings, factory, engine, tenant_id, _partner_ref = await _setup_checkout_app()

    nopid_ref = "kk_partner_nopid_001"
    replay_ref = "kk_partner_replay_002"
    consumed_tx_id = "kk_tx_already_consumed_999"

    async with factory() as seed_db:
        seed_db.add_all(
            [
                Payment(
                    tenant_id=tenant_id,
                    idempotency_key="idem_nopid_001",
                    mode="test",
                    amount=15000,
                    currency="XOF",
                    country="BJ",
                    payment_method="mobile_money",
                    status="PENDING",
                    provider="kkiapay",
                    provider_reference=nopid_ref,
                ),
                Payment(
                    tenant_id=tenant_id,
                    idempotency_key="idem_consumed_001",
                    mode="test",
                    amount=15000,
                    currency="XOF",
                    country="BJ",
                    payment_method="mobile_money",
                    status="SUCCEEDED",
                    provider="kkiapay",
                    provider_reference=consumed_tx_id,
                ),
                Payment(
                    tenant_id=tenant_id,
                    idempotency_key="idem_replay_002",
                    mode="test",
                    amount=15000,
                    currency="XOF",
                    country="BJ",
                    payment_method="mobile_money",
                    status="PENDING",
                    provider="kkiapay",
                    provider_reference=replay_ref,
                ),
            ]
        )
        await seed_db.commit()

    nopid_token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref=nopid_ref,
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url="https://merchant.example.com/return",
        cancel_url=None,
        secret=settings.admin_session_secret,
        ttl_seconds=900,
        require_https=False,
    )
    replay_token = create_checkout_token(
        tenant_id=tenant_id,
        partner_ref=replay_ref,
        amount=15000,
        currency="XOF",
        sandbox=True,
        return_url="https://merchant.example.com/return",
        cancel_url=None,
        secret=settings.admin_session_secret,
        ttl_seconds=900,
        require_https=False,
    )

    try:
        with respx.mock(assert_all_called=False) as mock_router:
            mock_router.post(f"{KKIAPAY_SANDBOX_URL}/api/v1/transactions/status").mock(
                side_effect=[
                    # Cas 1 : absence de partnerId/stateData
                    httpx.Response(
                        200,
                        json={"status": "SUCCESS", "amount": 15000, "currency": "XOF"},
                    ),
                    # Cas 2 : transaction_id déjà consommé sur une autre commande du tenant
                    httpx.Response(
                        200,
                        json={
                            "status": "SUCCESS",
                            "amount": 15000,
                            "currency": "XOF",
                            "partnerId": replay_ref,
                        },
                    ),
                ]
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                resp_nopid = await client.post(
                    f"/v1/checkout/kkiapay/{nopid_token}/confirm",
                    json={"transaction_id": "kk_tx_without_partner_001"},
                )
                assert resp_nopid.status_code == 422

                resp_replay = await client.post(
                    f"/v1/checkout/kkiapay/{replay_token}/confirm",
                    json={"transaction_id": consumed_tx_id},
                )
                assert resp_replay.status_code == 409

        async with factory() as verify_db:
            nopid_pay = (
                await verify_db.execute(select(Payment).where(Payment.idempotency_key == "idem_nopid_001"))
            ).scalar_one()
            assert nopid_pay.status == "PENDING"
            assert nopid_pay.provider_reference == nopid_ref

            replay_pay = (
                await verify_db.execute(select(Payment).where(Payment.idempotency_key == "idem_replay_002"))
            ).scalar_one()
            assert replay_pay.status == "PENDING"
            assert replay_pay.provider_reference == replay_ref
    finally:
        await container.http_client.aclose()
        await engine.dispose()


async def test_webhooks_strict_mode_isolation_test_vs_live() -> None:
    """@brief Régression Red-Team #3 : un webhook signé `test` ne peut transiter un paiement `live`."""
    settings = Settings(
        app_env="test",
        app_base_url="https://pay.example.test",
        deployment_mode="solo",
        master_encryption_key=base64.b64encode(os.urandom(32)).decode("ascii"),
        ip_hash_salt="test_ip_salt_isolation_123456",
        admin_session_secret="test_admin_secret_isolation_1234567890_min32",
        entropy_external_enabled=False,
    )
    shared_http = httpx.AsyncClient()
    registry = ProviderRegistry()
    registry.register(_load_fedapay_adapter(shared_http))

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
    db_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    test_webhook_secret = "whsec_fedapay_test_isolated_111"
    live_webhook_secret = "whsec_fedapay_live_isolated_222"

    async with db_factory() as seed_db:
        tenant = Tenant(
            name="Boutique Isolation Mode",
            slug="boutique-isolation-mode",
            webhook_url="https://merchant.example.com/webhooks",
        )
        seed_db.add(tenant)
        await seed_db.flush()

        blob_test, kv_test = cipher.encrypt(
            {"secret_key": "sk_test_fdp", "webhook_secret": test_webhook_secret},
            tenant_id=tenant.id,
            provider="fedapay",
        )
        blob_live, kv_live = cipher.encrypt(
            {"secret_key": "sk_live_fdp", "webhook_secret": live_webhook_secret},
            tenant_id=tenant.id,
            provider="fedapay",
        )
        seed_db.add_all(
            [
                ProviderConfig(
                    tenant_id=tenant.id,
                    provider="fedapay",
                    mode="test",
                    encrypted_credentials=blob_test,
                    key_version=kv_test,
                    masked_hint="****111",
                    priority=1,
                    supported_countries=["BJ"],
                    is_active=True,
                ),
                ProviderConfig(
                    tenant_id=tenant.id,
                    provider="fedapay",
                    mode="live",
                    encrypted_credentials=blob_live,
                    key_version=kv_live,
                    masked_hint="****222",
                    priority=1,
                    supported_countries=["BJ"],
                    is_active=True,
                ),
                Payment(
                    tenant_id=tenant.id,
                    idempotency_key="idem_live_isolation_001",
                    mode="live",
                    amount=25000,
                    currency="XOF",
                    country="BJ",
                    payment_method="mobile_money",
                    status="PENDING",
                    provider="fedapay",
                    provider_reference="998877",
                ),
            ]
        )
        await seed_db.commit()
        tenant_id = tenant.id

    app = create_app(container=container, settings=settings, enable_background_workers=False)

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with db_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db

    raw_body = json.dumps(
        {
            "name": "transaction.approved",
            "entity": {"id": 998877, "status": "approved"},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    now_ts = int(time.time())
    signed_payload = f"{now_ts}.".encode("ascii") + raw_body
    test_sig = hmac.new(test_webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    live_sig = hmac.new(live_webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # 1. Webhook signé avec la clé `test` -> ne doit JAMAIS valider le paiement `live`
            resp_test = await client.post(
                f"/v1/webhooks/inbound/fedapay/{tenant_id}",
                content=raw_body,
                headers={"X-FEDAPAY-SIGNATURE": f"t={now_ts},s={test_sig}"},
            )
            assert resp_test.status_code in {200, 401, 404}

        async with db_factory() as verify_db:
            live_pay = (
                await verify_db.execute(
                    select(Payment).where(Payment.idempotency_key == "idem_live_isolation_001")
                )
            ).scalar_one()
            assert live_pay.status == "PENDING"

            deliveries = (
                await verify_db.execute(
                    select(WebhookDelivery).where(WebhookDelivery.payment_id == live_pay.id)
                )
            ).scalars().all()
            assert len(deliveries) == 0

        # 2. Webhook signé avec la clé `live` légitime -> doit faire transiter le paiement `live`
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp_live = await client.post(
                f"/v1/webhooks/inbound/fedapay/{tenant_id}",
                content=raw_body,
                headers={"X-FEDAPAY-SIGNATURE": f"t={now_ts},s={live_sig}"},
            )
            assert resp_live.status_code == 200

        async with db_factory() as verify_db:
            live_pay_after = (
                await verify_db.execute(
                    select(Payment).where(Payment.idempotency_key == "idem_live_isolation_001")
                )
            ).scalar_one()
            assert live_pay_after.status == "SUCCEEDED"
    finally:
        await shared_http.aclose()
        await engine.dispose()
