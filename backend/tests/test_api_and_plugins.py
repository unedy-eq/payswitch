"""@brief Tests d'intégration Socle v2 : Plugin-per-Folder, Paiements, Webhooks globaux/tenant, S-01..S-08."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.application.plugin_loader import ProviderRegistry
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.infrastructure.config import get_settings
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.main import create_app
from app.infrastructure.persistence.database import Base, get_db
from app.infrastructure.persistence.models import ApiKey, AuditLog, Payment, Tenant, WebhookDelivery
from app.infrastructure.persistence.state_machine import transition_payment_status
from app.infrastructure.resilience.http_pool import create_shared_http_client
from app.infrastructure.resilience.stores import InMemoryCircuitStore, InMemoryTokenCache
from app.infrastructure.security.auth import generate_api_key
from app.infrastructure.security.crypto import AesGcmSecretCipher
from app.infrastructure.security.rate_limit import InMemoryRateLimiter
from tests.contract_suite import assert_provider_contract


@pytest.fixture(autouse=True)
def _configure_test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """@brief Injecte des variables d'environnement de test valides avant chaque test."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DEPLOYMENT_MODE", "solo")
    monkeypatch.setenv("MASTER_ENCRYPTION_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))
    monkeypatch.setenv("IP_HASH_SALT", "test_salt_payswitch_12345")
    monkeypatch.setenv("ADMIN_SESSION_SECRET", "test_admin_secret_payswitch_1234567890")
    monkeypatch.setenv("ENTROPY_EXTERNAL_ENABLED", "false")
    get_settings.cache_clear()


def _create_sample_plugin_folder(base_dir: Path) -> None:
    """@brief Crée un connecteur temporaire complet pour valider l'auto-découverte Plugin-per-Folder."""
    plugin_dir = base_dir / "sample_psp"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "manifest.yaml").write_text(
        "\n".join(
            [
                "slug: sample_psp",
                "display_name: Sample PSP",
                "region: Ouest",
                "countries: [BJ, CI]",
                "currencies: [XOF]",
                "methods: [mobile_money, card]",
                "supports_sandbox: true",
                "supports_refund: true",
                "credentials_schema:",
                "  - name: secret_key",
                "    label: Secret Key",
                "    secret: true",
                "    required: true",
            ]
        ),
        encoding="utf-8",
    )
    (plugin_dir / "adapter.py").write_text(
        '''import hashlib
import hmac
import json

from app.domain.entities import NormalizedWebhookEvent, ProviderManifest, ProviderPaymentResult
from app.domain.ports import BasePaymentProvider


class SampleAdapter(BasePaymentProvider):
    def __init__(self, manifest: ProviderManifest, **_deps: object) -> None:
        self.manifest = manifest

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        return credentials.get("secret_key", "").startswith("sk_live_sample")

    async def create_payment(
        self, credentials: dict[str, str], mode: str, **kwargs: object
    ) -> ProviderPaymentResult:
        return ProviderPaymentResult("psp_ref_42", "https://psp.test/pay/42", "PENDING", {})

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        return "SUCCEEDED"

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        secret = credentials["secret_key"].encode()
        expected = hmac.new(secret, raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, headers.get("x-sig", "")):
            raise ValueError("bad signature")
        data = json.loads(raw_body.decode("utf-8"))
        return NormalizedWebhookEvent(
            data["ref"],
            "SUCCEEDED",
            "payment.succeeded",
            provider_fee=300,
            net_amount=14700,
        )

    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        return True


def create_adapter(manifest: ProviderManifest, **deps: object) -> BasePaymentProvider:
    return SampleAdapter(manifest=manifest, **deps)
''',
        encoding="utf-8",
    )


async def test_state_machine_and_idempotency_constraint() -> None:
    """@brief Vérifie S-02 : transitions terminales protégées et unicité `(tenant_id, idempotency_key)`."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        tenant = Tenant(name="Boutique Cotonou", slug="boutique-cotonou")
        session.add(tenant)
        await session.flush()

        payment = Payment(
            tenant_id=tenant.id,
            idempotency_key="ord_1001",
            mode="live",
            amount=15000,
            currency="XOF",
            country="BJ",
            payment_method="mobile_money",
            status="PENDING",
            provider="sample_psp",
        )
        session.add(payment)
        await session.commit()

        updated, changed = await transition_payment_status(
            session, tenant_id=tenant.id, payment_id=payment.id, target_status="SUCCEEDED"
        )
        assert changed is True and updated is not None and updated.status == "SUCCEEDED"

        updated, changed = await transition_payment_status(
            session, tenant_id=tenant.id, payment_id=payment.id, target_status="FAILED"
        )
        assert changed is False and updated is not None and updated.status == "SUCCEEDED"

        session.add(
            Payment(
                tenant_id=tenant.id,
                idempotency_key="ord_1001",
                mode="live",
                amount=15000,
                currency="XOF",
                country="BJ",
                status="CREATED",
                provider="sample_psp",
            )
        )
        with pytest.raises(IntegrityError):
            await session.commit()
        await session.rollback()

    await engine.dispose()


async def test_plugin_discovery_oss_boundary_payments_and_inbound_webhooks(tmp_path: Path) -> None:
    """@brief Vérifie Plugin-per-Folder, absence de routes Pro en OSS, paiements et webhooks globaux."""
    _create_sample_plugin_folder(tmp_path)
    cfg = get_settings()
    registry = ProviderRegistry()
    assert registry.discover_from_directory(tmp_path) == 1
    assert_provider_contract(registry.get("sample_psp"))

    circuit_store = InMemoryCircuitStore()
    container = RuntimeContainer(
        settings=cfg,
        http_client=create_shared_http_client(),
        registry=registry,
        cipher=AesGcmSecretCipher(settings=cfg),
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
        tenant_a = Tenant(name="Marchand A", slug="marchand-a")
        tenant_b = Tenant(name="Marchand B", slug="marchand-b")
        seed_db.add_all([tenant_a, tenant_b])
        await seed_db.flush()

        raw_a, pref_a, hash_a = generate_api_key("live")
        raw_b, pref_b, hash_b = generate_api_key("live")
        key_a = ApiKey(tenant_id=tenant_a.id, name="Key A", mode="live", key_prefix=pref_a, key_hash=hash_a)
        key_b = ApiKey(tenant_id=tenant_b.id, name="Key B", mode="live", key_prefix=pref_b, key_hash=hash_b)
        seed_db.add_all([key_a, key_b])
        await seed_db.commit()
        key_a_id = key_a.id

    app = create_app(container=container, settings=cfg, enable_background_workers=False)

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db

    with TestClient(app) as client:
        # 1. Aucun endpoint Pro/Analytics/Retraits dans le repo Open Source
        assert client.get("/v1/admin/analytics/overview").status_code == 404
        assert client.get("/v1/pro/treasury/overview").status_code == 404

        # 2. Catalogue auto-généré depuis manifest.yaml
        cat_res = client.get("/v1/admin/providers/catalog", headers={"Authorization": f"Bearer {raw_a}"})
        assert cat_res.status_code == 200
        assert cat_res.json()[0]["slug"] == "sample_psp"

        # 3. Enregistrement + test connexion BYOK (jamais en clair)
        put_res = client.put(
            "/v1/admin/providers/sample_psp",
            headers={"Authorization": f"Bearer {raw_a}"},
            json={"mode": "live", "credentials": {"secret_key": "sk_live_sample_9999"}, "priority": 1},
        )
        assert put_res.status_code == 200
        assert put_res.json()["masked_hint"] == "****9999"

        test_res = client.post(
            "/v1/admin/providers/sample_psp/test?mode=live",
            headers={"Authorization": f"Bearer {raw_a}"},
        )
        assert test_res.status_code == 200 and test_res.json()["is_active"] is True

        # 4. S-01 : Marchand B isolé
        assert (
            client.delete(
                f"/v1/admin/api-keys/{key_a_id}", headers={"Authorization": f"Bearer {raw_b}"}
            ).status_code
            == 404
        )

        # 5. Création paiement + idempotence (409 si conflit)
        pay_payload: dict[str, Any] = {
            "amount": 15000,
            "currency": "XOF",
            "country": "BJ",
            "payment_method": "mobile_money",
            "description": "Commande #491",
            "return_url": "https://merchant.example.com/ok",
        }
        p1 = client.post(
            "/v1/payments",
            headers={"Authorization": f"Bearer {raw_a}", "Idempotency-Key": "ord-491"},
            json=pay_payload,
        )
        assert p1.status_code == 201 and p1.json()["provider"] == "sample_psp"
        p1_id = p1.json()["id"]

        p_conflict = client.post(
            "/v1/payments",
            headers={"Authorization": f"Bearer {raw_a}", "Idempotency-Key": "ord-491"},
            json={**pay_payload, "amount": 20000},
        )
        assert p_conflict.status_code == 409

        # 6. S-03 : Webhook entrant global (sans tenant_id) + rejet signature invalide
        hook_body = json.dumps({"ref": "psp_ref_42"}).encode("utf-8")
        assert (
            client.post(
                "/v1/webhooks/inbound/sample_psp",
                headers={"X-Sig": "invalid_sig"},
                content=hook_body,
            ).status_code
            == 401
        )
        valid_sig = hmac.new(b"sk_live_sample_9999", hook_body, hashlib.sha256).hexdigest()
        hook_ok = client.post(
            "/v1/webhooks/inbound/sample_psp",
            headers={"X-Sig": valid_sig},
            content=hook_body,
        )
        assert hook_ok.status_code == 200 and hook_ok.json()["status"] == "ok"

        # Vérifier statut SUCCEEDED + écriture Outbox + AuditLog
        get_pay = client.get(f"/v1/payments/{p1_id}", headers={"Authorization": f"Bearer {raw_a}"})
        assert get_pay.status_code == 200 and get_pay.json()["status"] == "SUCCEEDED"

    async with factory() as verify_db:
        deliveries = (await verify_db.execute(select(WebhookDelivery))).scalars().all()
        logs = (await verify_db.execute(select(AuditLog))).scalars().all()
        assert len(deliveries) == 1 and deliveries[0].event_type == "payment.succeeded"
        assert any(log.action == "provider.key_updated" for log in logs)

    await engine.dispose()
