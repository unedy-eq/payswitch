"""@brief Tests BDD/TDD (RED) pour la détection et bascule réactive sur quotas PSP (PR #14)."""

from __future__ import annotations

import base64
import importlib.util
import os
import uuid
from collections.abc import AsyncGenerator, Callable, Sequence
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.application import initiate_payment as initiate_payment_mod
from app.application.initiate_payment import InitiatePaymentUseCase
from app.application.plugin_loader import ProviderRegistry, parse_manifest_file
from app.domain import entities
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.domain.entities import PaymentCandidate
from app.domain.ports import BasePaymentProvider
from app.infrastructure.config import Settings
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.main import create_app
from app.infrastructure.persistence.database import Base, get_db
from app.infrastructure.persistence.models import ApiKey, Payment, ProviderConfig, Tenant
from app.infrastructure.resilience.stores import InMemoryCircuitStore, InMemoryTokenCache
from app.infrastructure.security.auth import generate_api_key
from app.infrastructure.security.crypto import AesGcmSecretCipher
from app.infrastructure.security.rate_limit import InMemoryRateLimiter

CONNECTORS_DIR = Path(__file__).resolve().parents[1] / "app" / "connectors"
FEDAPAY_SANDBOX_URL = "https://sandbox-api.fedapay.com/v1"
CINETPAY_BASE_URL = "https://api-checkout.cinetpay.com/v2"
KKIAPAY_SANDBOX_URL = "https://api-sandbox.kkiapay.me"


def _require_quota_error_cls() -> type[Exception]:
    """@brief Résout `ProviderQuotaExceededError` depuis `app.domain.entities` (RED si absent)."""
    exc_cls = getattr(entities, "ProviderQuotaExceededError", None)
    assert isinstance(exc_cls, type) and issubclass(exc_cls, Exception), (
        "ProviderQuotaExceededError doit être défini dans app.domain.entities."
    )
    return exc_cls


def _load_connector(
    slug: str,
    http_client: httpx.AsyncClient,
    **extra_deps: Any,
) -> BasePaymentProvider:
    """@brief Charge dynamiquement un connecteur Vague 1 depuis `app/connectors/<slug>/`."""
    folder = CONNECTORS_DIR / slug
    manifest = parse_manifest_file(folder / "manifest.yaml")
    spec = importlib.util.spec_from_file_location(f"payswitch_quota_test_{slug}", folder / "adapter.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    factory_fn = cast(Callable[..., BasePaymentProvider], module.create_adapter)
    return factory_fn(manifest=manifest, http_client=http_client, **extra_deps)


def _fedapay_creds() -> dict[str, str]:
    """@brief Retourne des identifiants sandbox factices pour FedaPay."""
    return {"secret_key": "sk_sandbox_fdp_quota_001", "webhook_secret": "whsec_fdp_quota_001"}


def _cinetpay_creds() -> dict[str, str]:
    """@brief Retourne des identifiants factices pour CinetPay."""
    return {"apikey": "cp_apikey_quota_001", "site_id": "5871234", "secret_key": "cp_hmac_quota_001"}


def _kkiapay_creds() -> dict[str, str]:
    """@brief Retourne des identifiants sandbox factices pour KKiaPay."""
    return {
        "public_key": "pk_sandbox_kk_quota_001",
        "private_key": "priv_sandbox_kk_quota_001",
        "secret_key": "sec_sandbox_kk_quota_001",
        "webhook_secret": "whsec_kk_quota_001",
    }


def test_provider_quota_exceeded_error_exported_in_entities_and_initiate_payment() -> None:
    """@brief Vérifie l'export de `ProviderQuotaExceededError` dans `entities` et `initiate_payment`."""
    entities_cls = _require_quota_error_cls()
    app_cls = getattr(initiate_payment_mod, "ProviderQuotaExceededError", None)
    assert app_cls is entities_cls, (
        "ProviderQuotaExceededError doit être ré-exportée dans app.application.initiate_payment."
    )

    err = cast(Any, entities_cls)("Plafond dépassé", code="642", provider="cinetpay")
    assert getattr(err, "code", None) == "642"
    assert "Plafond" in str(err)


async def test_fedapay_quota_rejection_fails_over_to_kkiapay_without_tripping_circuit_breaker() -> None:
    """@brief 5 refus quota FedaPay HTTP 422/400 basculent vers KKiaPay sans ouvrir le CircuitBreaker."""
    _require_quota_error_cls()
    shared_http = httpx.AsyncClient()
    registry = ProviderRegistry()
    registry.register(_load_connector("fedapay", shared_http))
    registry.register(
        _load_connector(
            "kkiapay",
            shared_http,
            checkout_base_url="https://pay.example.test",
            checkout_signing_secret="test_quota_checkout_signing_secret_32b",
        )
    )

    circuit_store = InMemoryCircuitStore()
    circuit_breaker = CircuitBreaker(circuit_store, failure_threshold=3, recovery_timeout_seconds=60.0)
    use_case = InitiatePaymentUseCase(
        registry=registry,
        circuit_breaker=circuit_breaker,
        bulkhead=ProviderBulkhead(),
    )

    candidates = [
        PaymentCandidate(
            provider="fedapay",
            priority=1,
            supported_countries=frozenset({"BJ"}),
            credentials=_fedapay_creds(),
        ),
        PaymentCandidate(
            provider="kkiapay",
            priority=2,
            supported_countries=frozenset({"BJ"}),
            credentials=_kkiapay_creds(),
        ),
    ]

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            mock_router.post(f"{FEDAPAY_SANDBOX_URL}/transactions").mock(
                side_effect=[
                    httpx.Response(422, json={"message": "Plafond hebdomadaire dépassé"}),
                    httpx.Response(400, json={"message": "Transaction limit exceeded for merchant"}),
                    httpx.Response(422, json={"message": "Plafond journalier atteint"}),
                    httpx.Response(400, json={"message": "Quota maximum dépassé"}),
                    httpx.Response(422, json={"message": "Montant supérieur au plafond autorisé"}),
                ]
            )

            for idx in range(5):
                outcome = await use_case.execute(
                    candidates,
                    mode="test",
                    amount=15000,
                    currency="XOF",
                    country="BJ",
                    description="Paiement bascule quota",
                    return_url="https://merchant.example.com/return",
                    cancel_url="https://merchant.example.com/cancel",
                    customer={"email": "client@example.com"},
                    idempotency_key=f"idem_quota_fdp_{idx}",
                    webhook_url_builder=lambda slug: f"https://api.example.com/v1/webhooks/{slug}",
                    payment_method="mobile_money",
                )
                assert outcome.provider == "kkiapay"
                assert outcome.failover_used is True
                assert any(
                    entry.get("provider") == "fedapay"
                    and entry.get("reason") == "provider_quota_rejected"
                    for entry in outcome.failover_history
                )
                rejected = getattr(outcome, "rejected_providers", None)
                assert isinstance(rejected, (list, tuple)) and len(rejected) == 1
                assert rejected[0][0] == "fedapay"
                assert rejected[0][1] == 15000

        # Le circuit FedaPay ne doit JAMAIS s'ouvrir après 5 refus de quota
        assert await circuit_breaker.allow_request("fedapay") is True
        snapshot = await circuit_store.get("fedapay")
        assert snapshot.failure_count == 0
    finally:
        await shared_http.aclose()


async def test_cinetpay_quota_codes_and_anti_false_positive_exclusions() -> None:
    """@brief CinetPay 642/807/808/809 déclenchent la bascule ; 641/401/500/429 nu ne la déclenchent pas."""
    quota_exc_cls = _require_quota_error_cls()
    shared_http = httpx.AsyncClient()
    cinetpay = _load_connector("cinetpay", shared_http)
    creds = _cinetpay_creds()

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            mock_router.post(f"{CINETPAY_BASE_URL}/payment").mock(
                side_effect=[
                    httpx.Response(200, json={"code": "642", "message": "ERROR_AMOUNT_TOO_HIGH"}),
                    httpx.Response(200, json={"code": "807", "message": "Plafond journalier atteint"}),
                    httpx.Response(200, json={"code": "808", "message": "Plafond mensuel dépassé"}),
                    httpx.Response(200, json={"code": "809", "message": "Limite solde marchand"}),
                    httpx.Response(200, json={"code": "641", "message": "ERROR_AMOUNT_TOO_LOW"}),
                    httpx.Response(401, json={"code": "600", "message": "Unauthorized"}),
                    httpx.Response(500, json={"message": "Internal server error"}),
                    httpx.Response(429, json={"message": "Too many requests"}),
                ]
            )

            for idx, expected_code in enumerate(("642", "807", "808", "809")):
                with pytest.raises(quota_exc_cls) as exc_info:
                    await cinetpay.create_payment(
                        creds,
                        "test",
                        amount=50000,
                        currency="XOF",
                        country="CI",
                        description="Test quota CinetPay",
                        return_url="https://merchant.example.com/return",
                        cancel_url=None,
                        customer={"email": "client@example.com"},
                        idempotency_key=f"idem_cp_q_{idx}",
                        webhook_url="https://api.example.com/v1/webhooks/cinetpay",
                    )
                assert getattr(exc_info.value, "code", None) == expected_code

            for idx in range(4):
                with pytest.raises(RuntimeError) as err_info:
                    await cinetpay.create_payment(
                        creds,
                        "test",
                        amount=50000,
                        currency="XOF",
                        country="CI",
                        description="Test exclusion CinetPay",
                        return_url="https://merchant.example.com/return",
                        cancel_url=None,
                        customer={"email": "client@example.com"},
                        idempotency_key=f"idem_cp_excl_{idx}",
                        webhook_url="https://api.example.com/v1/webhooks/cinetpay",
                    )
                assert not isinstance(err_info.value, quota_exc_cls)
    finally:
        await shared_http.aclose()


async def test_cinetpay_http_500_still_increments_circuit_breaker_unlike_quota() -> None:
    """@brief Vérifie qu'une HTTP 500 incrémente le CircuitBreaker contrairement au rejet quota."""
    _require_quota_error_cls()
    shared_http = httpx.AsyncClient()
    registry = ProviderRegistry()
    registry.register(_load_connector("cinetpay", shared_http))
    registry.register(
        _load_connector(
            "kkiapay",
            shared_http,
            checkout_base_url="https://pay.example.test",
            checkout_signing_secret="test_quota_checkout_signing_secret_32b",
        )
    )

    circuit_store = InMemoryCircuitStore()
    circuit_breaker = CircuitBreaker(circuit_store, failure_threshold=2, recovery_timeout_seconds=60.0)
    use_case = InitiatePaymentUseCase(
        registry=registry,
        circuit_breaker=circuit_breaker,
        bulkhead=ProviderBulkhead(),
    )
    candidates = [
        PaymentCandidate("cinetpay", 1, frozenset({"BJ"}), _cinetpay_creds()),
        PaymentCandidate("kkiapay", 2, frozenset({"BJ"}), _kkiapay_creds()),
    ]

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            mock_router.post(f"{CINETPAY_BASE_URL}/payment").mock(
                return_value=httpx.Response(500, json={"message": "Internal Server Error"})
            )

            outcome = await use_case.execute(
                candidates,
                mode="test",
                amount=15000,
                currency="XOF",
                country="BJ",
                description="Test HTTP 500 circuit",
                return_url="https://merchant.example.com/return",
                cancel_url=None,
                customer={"email": "client@example.com"},
                idempotency_key="idem_cp_500_cb",
                webhook_url_builder=lambda slug: f"https://api.example.com/v1/webhooks/{slug}",
            )
            assert outcome.provider == "kkiapay"
            snapshot = await circuit_store.get("cinetpay")
            assert snapshot.failure_count == 1
    finally:
        await shared_http.aclose()


async def test_contextual_router_finalize_selection_propagates_rejected_providers_and_legacy_compat() -> None:
    """@brief Vérifie propagation `rejected_providers`/`outcome_reason` et rétro-compatibilité 3 args."""
    _require_quota_error_cls()
    routing_decision_cls = getattr(entities, "RoutingDecision", None)
    assert callable(routing_decision_cls)
    decision_factory = cast(Callable[..., Any], routing_decision_cls)

    shared_http = httpx.AsyncClient()
    registry = ProviderRegistry()
    registry.register(_load_connector("fedapay", shared_http))
    registry.register(
        _load_connector(
            "kkiapay",
            shared_http,
            checkout_base_url="https://pay.example.test",
            checkout_signing_secret="test_quota_checkout_signing_secret_32b",
        )
    )

    extended_calls: list[dict[str, Any]] = []

    class _ExtendedRouter:
        async def rank_candidates(
            self,
            candidates: Sequence[PaymentCandidate],
            *,
            country: str,
            currency: str,
            payment_method: str | None,
        ) -> list[PaymentCandidate]:
            return list(candidates)

        async def select_candidates(self, candidates: Sequence[PaymentCandidate], *, context: Any) -> Any:
            return decision_factory(ranked=list(candidates), preflight_history=[], reservation_token="tok_ext")

        async def finalize_selection(
            self,
            reservation_token: str | None,
            *,
            succeeded: bool,
            selected_provider: str | None,
            rejected_providers: Sequence[tuple[str, int, str | None]] = (),
            outcome_reason: str | None = None,
        ) -> None:
            extended_calls.append(
                {
                    "token": reservation_token,
                    "succeeded": succeeded,
                    "selected_provider": selected_provider,
                    "rejected_providers": list(rejected_providers),
                    "outcome_reason": outcome_reason,
                }
            )

    class _LegacyThreeArgRouter:
        def __init__(self) -> None:
            self.calls: list[tuple[str | None, bool, str | None]] = []

        async def rank_candidates(
            self,
            candidates: Sequence[PaymentCandidate],
            *,
            country: str,
            currency: str,
            payment_method: str | None,
        ) -> list[PaymentCandidate]:
            return list(candidates)

        async def select_candidates(self, candidates: Sequence[PaymentCandidate], *, context: Any) -> Any:
            return decision_factory(ranked=list(candidates), preflight_history=[], reservation_token="tok_leg")

        async def finalize_selection(
            self,
            reservation_token: str | None,
            *,
            succeeded: bool,
            selected_provider: str | None,
        ) -> None:
            self.calls.append((reservation_token, succeeded, selected_provider))

    candidates = [
        PaymentCandidate("fedapay", 1, frozenset({"BJ"}), _fedapay_creds()),
        PaymentCandidate("kkiapay", 2, frozenset({"BJ"}), _kkiapay_creds()),
    ]

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            mock_router.post(f"{FEDAPAY_SANDBOX_URL}/transactions").mock(
                return_value=httpx.Response(422, json={"message": "Plafond journalier dépassé"})
            )

            # 1. Routeur étendu avec auto_finalize_success=True
            ext_uc = InitiatePaymentUseCase(
                registry=registry,
                circuit_breaker=CircuitBreaker(InMemoryCircuitStore()),
                bulkhead=ProviderBulkhead(),
                router_extension=_ExtendedRouter(),
            )
            outcome_ext = await ext_uc.execute(
                candidates,
                mode="test",
                amount=20000,
                currency="XOF",
                country="BJ",
                description="Test extended finalize",
                return_url="https://merchant.example.com/return",
                cancel_url=None,
                customer={"email": "a@example.com"},
                idempotency_key="idem_ext_finalize_1",
                webhook_url_builder=lambda s: f"https://api.example.com/v1/webhooks/{s}",
                auto_finalize_success=True,
            )
            assert outcome_ext.provider == "kkiapay"
            assert len(extended_calls) == 1
            assert extended_calls[0]["succeeded"] is True
            assert extended_calls[0]["selected_provider"] == "kkiapay"
            assert len(extended_calls[0]["rejected_providers"]) == 1
            assert extended_calls[0]["rejected_providers"][0][0] == "fedapay"
            assert extended_calls[0]["rejected_providers"][0][1] == 20000
            assert isinstance(extended_calls[0]["outcome_reason"], str)
            assert len(extended_calls[0]["outcome_reason"]) > 0

            # 2. Routeur historique n'acceptant que 3 paramètres
            legacy_router = _LegacyThreeArgRouter()
            leg_uc = InitiatePaymentUseCase(
                registry=registry,
                circuit_breaker=CircuitBreaker(InMemoryCircuitStore()),
                bulkhead=ProviderBulkhead(),
                router_extension=legacy_router,
            )
            outcome_leg = await leg_uc.execute(
                candidates,
                mode="test",
                amount=20000,
                currency="XOF",
                country="BJ",
                description="Test legacy 3-arg finalize",
                return_url="https://merchant.example.com/return",
                cancel_url=None,
                customer={"email": "a@example.com"},
                idempotency_key="idem_leg_finalize_2",
                webhook_url_builder=lambda s: f"https://api.example.com/v1/webhooks/{s}",
                auto_finalize_success=True,
            )
            assert outcome_leg.provider == "kkiapay"
            assert legacy_router.calls == [("tok_leg", True, "kkiapay")]
    finally:
        await shared_http.aclose()


async def test_payments_endpoint_propagates_rejected_providers_and_integrity_error(tmp_path: Path) -> None:
    """@brief Vérifie `POST /v1/payments` (`auto_finalize_success=False`) sur succès et `IntegrityError`."""
    _require_quota_error_cls()
    routing_decision_cls = getattr(entities, "RoutingDecision", None)
    assert callable(routing_decision_cls)
    decision_factory = cast(Callable[..., Any], routing_decision_cls)

    settings = Settings(
        app_env="test",
        app_base_url="https://pay.example.test",
        deployment_mode="solo",
        master_encryption_key=base64.b64encode(os.urandom(32)).decode("ascii"),
        ip_hash_salt="test_ip_salt_quota_api_123456",
        admin_session_secret="test_admin_secret_quota_api_1234567890_min32",
        entropy_external_enabled=False,
    )
    shared_http = httpx.AsyncClient()
    registry = ProviderRegistry()
    registry.register(_load_connector("fedapay", shared_http))
    registry.register(
        _load_connector(
            "kkiapay",
            shared_http,
            checkout_base_url=settings.app_base_url,
            checkout_signing_secret=settings.admin_session_secret,
        )
    )

    finalize_events: list[dict[str, Any]] = []
    race_callback: dict[str, Any] = {"enabled": False}

    db_file = tmp_path / "quota_payments.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as seed_db:
        tenant = Tenant(name="Marchand Quota", slug="marchand-quota")
        seed_db.add(tenant)
        await seed_db.flush()

        raw_key, key_prefix, key_hash = generate_api_key("test")
        seed_db.add(
            ApiKey(
                tenant_id=tenant.id,
                name="Test Key",
                mode="test",
                key_prefix=key_prefix,
                key_hash=key_hash,
            )
        )

        cipher = AesGcmSecretCipher(settings=settings)
        blob_fdp, kv_fdp = cipher.encrypt(_fedapay_creds(), tenant_id=tenant.id, provider="fedapay")
        blob_kk, kv_kk = cipher.encrypt(_kkiapay_creds(), tenant_id=tenant.id, provider="kkiapay")
        seed_db.add_all(
            [
                ProviderConfig(
                    tenant_id=tenant.id,
                    provider="fedapay",
                    mode="test",
                    encrypted_credentials=blob_fdp,
                    key_version=kv_fdp,
                    masked_hint="****fdp",
                    priority=1,
                    supported_countries=["BJ"],
                    is_active=True,
                ),
                ProviderConfig(
                    tenant_id=tenant.id,
                    provider="kkiapay",
                    mode="test",
                    encrypted_credentials=blob_kk,
                    key_version=kv_kk,
                    masked_hint="****kk",
                    priority=2,
                    supported_countries=["BJ"],
                    is_active=True,
                ),
            ]
        )
        await seed_db.commit()
        tenant_id = tenant.id

    class _RecordingRouter:
        async def rank_candidates(
            self,
            candidates: Sequence[PaymentCandidate],
            *,
            country: str,
            currency: str,
            payment_method: str | None,
        ) -> list[PaymentCandidate]:
            return list(candidates)

        async def select_candidates(self, candidates: Sequence[PaymentCandidate], *, context: Any) -> Any:
            return decision_factory(
                ranked=list(candidates),
                preflight_history=[],
                reservation_token=f"res_{uuid.uuid4().hex[:8]}",
            )

        async def finalize_selection(
            self,
            reservation_token: str | None,
            *,
            succeeded: bool,
            selected_provider: str | None,
            rejected_providers: Sequence[tuple[str, int, str | None]] = (),
            outcome_reason: str | None = None,
        ) -> None:
            finalize_events.append(
                {
                    "token": reservation_token,
                    "succeeded": succeeded,
                    "selected_provider": selected_provider,
                    "rejected_providers": list(rejected_providers),
                    "outcome_reason": outcome_reason,
                }
            )

    circuit_store = InMemoryCircuitStore()
    container = RuntimeContainer(
        settings=settings,
        http_client=shared_http,
        registry=registry,
        cipher=AesGcmSecretCipher(settings=settings),
        circuit_store=circuit_store,
        token_cache=InMemoryTokenCache(),
        rate_limiter=InMemoryRateLimiter(),
        circuit_breaker=CircuitBreaker(circuit_store),
        bulkhead=ProviderBulkhead(),
        router_extension=_RecordingRouter(),
    )
    app = create_app(container=container, settings=settings, enable_background_workers=False)

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db

    async def _fdp_side_effect(_request: httpx.Request) -> httpx.Response:
        if race_callback["enabled"]:
            # Simule une insertion concurrente pour provoquer IntegrityError au db.commit() de payments.py
            async with factory() as racing_db:
                racing_db.add(
                    Payment(
                        tenant_id=tenant_id,
                        idempotency_key="idem_api_race_002",
                        mode="test",
                        amount=15000,
                        currency="XOF",
                        country="BJ",
                        payment_method="mobile_money",
                        status="PENDING",
                        provider="kkiapay",
                        provider_reference="kk_race_existing_002",
                    )
                )
                await racing_db.commit()
        return httpx.Response(422, json={"message": "Plafond mensuel dépassé"})

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            mock_router.post(f"{FEDAPAY_SANDBOX_URL}/transactions").mock(side_effect=_fdp_side_effect)

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                # 1. Succès après bascule quota FedaPay -> KKiaPay
                resp1 = await client.post(
                    "/v1/payments",
                    headers={"Authorization": f"Bearer {raw_key}", "Idempotency-Key": "idem_api_quota_001"},
                    json={
                        "amount": 15000,
                        "currency": "XOF",
                        "country": "BJ",
                        "description": "Test bascule API",
                        "return_url": "https://merchant.example.com/return",
                        "payment_method": "mobile_money",
                    },
                )
                assert resp1.status_code == 201
                body1 = resp1.json()
                assert body1["provider"] == "kkiapay"
                assert body1["failover_used"] is True
                assert len(finalize_events) == 1
                assert finalize_events[0]["succeeded"] is True
                assert finalize_events[0]["selected_provider"] == "kkiapay"
                assert finalize_events[0]["rejected_providers"][0][0] == "fedapay"
                assert finalize_events[0]["rejected_providers"][0][1] == 15000
                assert isinstance(finalize_events[0]["outcome_reason"], str)

                # 2. Collision IntegrityError -> finalize_selection(succeeded=False) avec rejected_providers
                race_callback["enabled"] = True
                resp2 = await client.post(
                    "/v1/payments",
                    headers={"Authorization": f"Bearer {raw_key}", "Idempotency-Key": "idem_api_race_002"},
                    json={
                        "amount": 15000,
                        "currency": "XOF",
                        "country": "BJ",
                        "description": "Test collision IntegrityError",
                        "return_url": "https://merchant.example.com/return",
                        "payment_method": "mobile_money",
                    },
                )
                assert resp2.status_code == 201
                assert len(finalize_events) == 2
                assert finalize_events[1]["succeeded"] is False
                assert finalize_events[1]["selected_provider"] is None
                assert finalize_events[1]["rejected_providers"][0][0] == "fedapay"
                assert isinstance(finalize_events[1]["outcome_reason"], str)
                assert len(finalize_events[1]["outcome_reason"]) > 0

        async with factory() as verify_db:
            persisted = (
                await verify_db.execute(select(Payment).where(Payment.idempotency_key == "idem_api_quota_001"))
            ).scalar_one()
            assert any(item.get("reason") == "provider_quota_rejected" for item in persisted.failover_history)
    finally:
        await shared_http.aclose()
        await engine.dispose()


async def test_all_vague1_test_connection_methods_are_non_destructive() -> None:
    """@brief Garantit que `test_connection()` ne crée jamais de paiement sur FedaPay, CinetPay et KKiaPay."""
    shared_http = httpx.AsyncClient()
    fedapay = _load_connector("fedapay", shared_http)
    cinetpay = _load_connector("cinetpay", shared_http)
    kkiapay = _load_connector("kkiapay", shared_http)

    try:
        with respx.mock(assert_all_called=True) as mock_router:
            fdp_route = mock_router.get(f"{FEDAPAY_SANDBOX_URL}/currencies").mock(
                return_value=httpx.Response(200, json={"v1/currencies": []})
            )
            cp_route = mock_router.post(f"{CINETPAY_BASE_URL}/payment/check").mock(
                return_value=httpx.Response(200, json={"code": "625"})
            )
            kk_route = mock_router.post(f"{KKIAPAY_SANDBOX_URL}/api/v1/transactions/status").mock(
                return_value=httpx.Response(404, json={"message": "not found"})
            )

            assert await fedapay.test_connection(_fedapay_creds(), "test") is True
            assert await cinetpay.test_connection(_cinetpay_creds(), "test") is True
            assert await kkiapay.test_connection(_kkiapay_creds(), "test") is True

            assert fdp_route.call_count == 1
            assert cp_route.call_count == 1
            assert kk_route.call_count == 1
    finally:
        await shared_http.aclose()
