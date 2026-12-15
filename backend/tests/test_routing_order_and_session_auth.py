"""@brief Tests TDD (RED) : routage atomique S-08, session Admin HMAC-SHA256, scrypt et durcissements J2."""

from __future__ import annotations

import base64
import os
import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.application.plugin_loader import ProviderRegistry
from app.domain.circuit_breaker import CircuitBreaker, ProviderBulkhead
from app.domain.entities import NormalizedWebhookEvent, ProviderManifest, ProviderPaymentResult
from app.domain.ports import BasePaymentProvider
from app.infrastructure.config import get_settings
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.main import create_app
from app.infrastructure.persistence.database import Base, get_db
from app.infrastructure.persistence.models import ApiKey, AuditLog, Payment, ProviderConfig, Tenant
from app.infrastructure.resilience.http_pool import create_shared_http_client
from app.infrastructure.resilience.stores import InMemoryCircuitStore, InMemoryTokenCache
from app.infrastructure.security.auth import generate_api_key
from app.infrastructure.security.crypto import AesGcmSecretCipher
from app.infrastructure.security.logging_filter import redact_sensitive_text
from app.infrastructure.security.rate_limit import InMemoryRateLimiter


@pytest.fixture(autouse=True)
def _configure_test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """@brief Injecte des variables d'environnement de test valides avant chaque test."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DEPLOYMENT_MODE", "solo")
    monkeypatch.setenv("MASTER_ENCRYPTION_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))
    monkeypatch.setenv("IP_HASH_SALT", "test_salt_routing_auth_12345")
    monkeypatch.setenv("ADMIN_SESSION_SECRET", "test_admin_secret_routing_auth_1234567890")
    monkeypatch.setenv("ENTROPY_EXTERNAL_ENABLED", "false")
    get_settings.cache_clear()


class _StubPaymentAdapter(BasePaymentProvider):
    """@brief Adaptateur PSP déterministe en mémoire pour les tests d'intégration J3."""

    def __init__(self, slug: str) -> None:
        """@brief Initialise l'adaptateur factice avec un manifest minimal valide.

        @param slug Identifiant unique du prestataire simulé.
        """
        self.manifest = ProviderManifest(
            slug=slug,
            display_name=slug.upper(),
            region="Ouest",
            countries=frozenset({"BJ", "CI", "SN"}),
            currencies=frozenset({"XOF"}),
            methods=frozenset({"mobile_money", "card"}),
            supports_sandbox=True,
            supports_refund=True,
            credentials_schema=(),
        )

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Valide systématiquement la connexion en environnement de test."""
        return bool(credentials.get("secret_key"))

    async def create_payment(
        self, credentials: dict[str, str], mode: str, **kwargs: Any
    ) -> ProviderPaymentResult:
        """@brief Retourne un paiement PENDING déterministe pour valider le flux API."""
        ref = f"{self.manifest.slug}_{mode}_{uuid.uuid4().hex[:10]}"
        return ProviderPaymentResult(
            provider_reference=ref,
            checkout_url=f"https://psp.test/{self.manifest.slug}/{ref}",
            status="PENDING",
            raw_meta={"mode": mode},
        )

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Retourne le statut SUCCEEDED pour les tests unitaires."""
        return "SUCCEEDED"

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        """@brief Retourne un événement webhook minimal normalisé."""
        return NormalizedWebhookEvent(
            provider_reference="ref_default",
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
class _J3TestHarness:
    """@brief Regroupe l'application FastAPI, SQLite, deux tenants et leurs clés live/test."""

    app: FastAPI
    container: RuntimeContainer
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    tenant_a_id: uuid.UUID
    tenant_b_id: uuid.UUID
    api_key_a_live: str
    api_key_a_test: str
    api_key_b_live: str


def _make_provider_config(
    cipher: AesGcmSecretCipher,
    *,
    tenant_id: uuid.UUID,
    provider: str,
    mode: str,
    priority: int,
) -> ProviderConfig:
    """@brief Crée une configuration PSP chiffrée AES-256-GCM prête pour l'insertion SQLite.

    @param cipher Instance de chiffrement AES-256-GCM.
    @param tenant_id Identifiant UUID du tenant propriétaire.
    @param provider Slug du prestataire.
    @param mode Environnement cible (`live` ou `test`).
    @param priority Rang de priorité initial.
    @return Instance ORM `ProviderConfig`.
    """
    encrypted, key_version = cipher.encrypt(
        {"secret_key": f"sk_{mode}_{provider}_secret_9999"},
        tenant_id=tenant_id,
        provider=provider,
    )
    return ProviderConfig(
        tenant_id=tenant_id,
        provider=provider,
        mode=mode,
        encrypted_credentials=encrypted,
        key_version=key_version,
        masked_hint="****9999",
        priority=priority,
        supported_countries=["BJ", "CI", "SN"],
        is_active=True,
    )


async def _build_harness(tmp_path: Path) -> _J3TestHarness:
    """@brief Construit un environnement complet avec 2 tenants, clés live/test et PSP wave/fedapay/cinetpay.

    @param tmp_path Répertoire temporaire Pytest pour la base SQLite isolée.
    @return Harnais complet prêt pour les tests HTTP asynchrones.
    """
    cfg = get_settings()
    registry = ProviderRegistry()
    for slug in ("wave", "fedapay", "cinetpay"):
        registry.register(_StubPaymentAdapter(slug=slug))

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

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'payswitch_j3.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as seed_db:
        tenant_a = Tenant(name="Marchand Alpha", slug="alpha-j3")
        tenant_b = Tenant(name="Marchand Beta", slug="beta-j3")
        seed_db.add_all([tenant_a, tenant_b])
        await seed_db.flush()

        raw_a_live, pref_a_live, hash_a_live = generate_api_key("live")
        raw_a_test, pref_a_test, hash_a_test = generate_api_key("test")
        raw_b_live, pref_b_live, hash_b_live = generate_api_key("live")

        seed_db.add_all(
            [
                ApiKey(
                    tenant_id=tenant_a.id,
                    name="Alpha Live",
                    mode="live",
                    key_prefix=pref_a_live,
                    key_hash=hash_a_live,
                ),
                ApiKey(
                    tenant_id=tenant_a.id,
                    name="Alpha Test",
                    mode="test",
                    key_prefix=pref_a_test,
                    key_hash=hash_a_test,
                ),
                ApiKey(
                    tenant_id=tenant_b.id,
                    name="Beta Live",
                    mode="live",
                    key_prefix=pref_b_live,
                    key_hash=hash_b_live,
                ),
                _make_provider_config(
                    cipher, tenant_id=tenant_a.id, provider="fedapay", mode="live", priority=1
                ),
                _make_provider_config(
                    cipher, tenant_id=tenant_a.id, provider="wave", mode="live", priority=2
                ),
                _make_provider_config(
                    cipher, tenant_id=tenant_a.id, provider="wave", mode="test", priority=1
                ),
                _make_provider_config(
                    cipher, tenant_id=tenant_b.id, provider="cinetpay", mode="live", priority=1
                ),
            ]
        )
        await seed_db.commit()
        tenant_a_id = tenant_a.id
        tenant_b_id = tenant_b.id

    app = create_app(container=container, settings=cfg, enable_background_workers=False)

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    return _J3TestHarness(
        app=app,
        container=container,
        engine=engine,
        session_factory=factory,
        tenant_a_id=tenant_a_id,
        tenant_b_id=tenant_b_id,
        api_key_a_live=raw_a_live,
        api_key_a_test=raw_a_test,
        api_key_b_live=raw_b_live,
    )


def test_password_scrypt_hashing_and_verification() -> None:
    """@brief Vérifie `hash_password` et `verify_password` : algorithme scrypt, sels uniques et rejet."""
    from app.infrastructure.security.session import hash_password, verify_password

    secret_pwd = "PaySwitch-Admin-S3cur3!"
    hash_1 = hash_password(secret_pwd)
    hash_2 = hash_password(secret_pwd)

    assert "scrypt" in hash_1.lower()
    assert hash_1 != hash_2
    assert verify_password(secret_pwd, hash_1) is True
    assert verify_password(secret_pwd, hash_2) is True
    assert verify_password("Wrong-Password-123!", hash_1) is False


def test_admin_session_token_sign_verify_tamper_and_expiry() -> None:
    """@brief Vérifie `create_admin_session_token` et `verify_admin_session_token` (préfixe, altération, TTL)."""
    from app.infrastructure.security.session import (
        create_admin_session_token,
        verify_admin_session_token,
    )

    tenant_id = uuid.uuid4()
    secret = "test_admin_secret_routing_auth_1234567890"

    token = create_admin_session_token(
        tenant_id=tenant_id,
        mode="live",
        secret=secret,
        ttl_seconds=3600,
    )
    assert token.startswith("ps_sess_")

    claims = verify_admin_session_token(token, secret=secret)
    assert claims.tenant_id == tenant_id
    assert claims.mode == "live"

    # Altération d'un seul caractère -> rejet explicite
    flipped = "A" if token[-1] != "A" else "B"
    tampered_token = token[:-1] + flipped
    with pytest.raises(ValueError):
        verify_admin_session_token(tampered_token, secret=secret)

    # Jeton déjà expiré (ttl_seconds=-1) -> rejet explicite
    expired_token = create_admin_session_token(
        tenant_id=tenant_id,
        mode="live",
        secret=secret,
        ttl_seconds=-1,
    )
    with pytest.raises(ValueError):
        verify_admin_session_token(expired_token, secret=secret)


async def test_patch_admin_routing_order_updates_priorities_and_writes_audit_log(tmp_path: Path) -> None:
    """@brief Vérifie `PATCH /v1/admin/routing/order` : mise à jour atomique en base et AuditLog S-08."""
    harness = await _build_harness(tmp_path)
    try:
        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {"Authorization": f"Bearer {harness.api_key_a_live}"}
            payload = {
                "mode": "live",
                "order": [
                    {"provider": "wave", "priority": 1},
                    {"provider": "fedapay", "priority": 2},
                ],
            }

            res = await client.patch("/v1/admin/routing/order", headers=headers, json=payload)
            assert res.status_code == 200
            assert res.json() == {
                "mode": "live",
                "items": [
                    {"provider": "wave", "priority": 1},
                    {"provider": "fedapay", "priority": 2},
                ],
            }

        async with harness.session_factory() as verify_db:
            configs_stmt = select(ProviderConfig).where(
                ProviderConfig.tenant_id == harness.tenant_a_id,
                ProviderConfig.mode == "live",
            )
            configs = {cfg.provider: cfg.priority for cfg in (await verify_db.execute(configs_stmt)).scalars()}
            assert configs == {"wave": 1, "fedapay": 2}

            audit_stmt = select(AuditLog).where(
                AuditLog.tenant_id == harness.tenant_a_id,
                AuditLog.action == "routing.order.updated",
            )
            audit_rows = (await verify_db.execute(audit_stmt)).scalars().all()
            assert len(audit_rows) == 1
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_patch_admin_routing_order_rejects_duplicates_empty_and_cross_tenant(tmp_path: Path) -> None:
    """@brief Vérifie les rejets 400/422 (doublon, liste vide) et 404 (inconnu, cross-tenant) sur routing/order."""
    harness = await _build_harness(tmp_path)
    try:
        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers_a = {"Authorization": f"Bearer {harness.api_key_a_live}"}

            # Doublon de provider -> 400 ou 422
            res_dup = await client.patch(
                "/v1/admin/routing/order",
                headers=headers_a,
                json={
                    "mode": "live",
                    "order": [
                        {"provider": "wave", "priority": 1},
                        {"provider": "wave", "priority": 2},
                    ],
                },
            )
            assert res_dup.status_code in {400, 422}

            # Liste vide -> 400 ou 422
            res_empty = await client.patch(
                "/v1/admin/routing/order",
                headers=headers_a,
                json={"mode": "live", "order": []},
            )
            assert res_empty.status_code in {400, 422}

            # Provider inconnu -> 404
            res_unknown = await client.patch(
                "/v1/admin/routing/order",
                headers=headers_a,
                json={"mode": "live", "order": [{"provider": "unknown_psp", "priority": 1}]},
            )
            assert res_unknown.status_code == 404

            # Provider appartenant uniquement au Tenant B (cross-tenant S-01) -> 404
            res_cross = await client.patch(
                "/v1/admin/routing/order",
                headers=headers_a,
                json={"mode": "live", "order": [{"provider": "cinetpay", "priority": 1}]},
            )
            assert res_cross.status_code == 404

        # Aucune priorité ne doit avoir été altérée
        async with harness.session_factory() as verify_db:
            configs_stmt = select(ProviderConfig).where(
                ProviderConfig.tenant_id == harness.tenant_a_id,
                ProviderConfig.mode == "live",
            )
            configs = {cfg.provider: cfg.priority for cfg in (await verify_db.execute(configs_stmt)).scalars()}
            assert configs == {"fedapay": 1, "wave": 2}
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_admin_auth_session_exchange_me_and_payments_access(tmp_path: Path) -> None:
    """@brief Vérifie `POST /v1/admin/auth/session`, `GET /v1/admin/auth/me` et accès `/v1/admin/payments`."""
    harness = await _build_harness(tmp_path)
    try:
        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            res_session = await client.post(
                "/v1/admin/auth/session",
                headers={"Authorization": f"Bearer {harness.api_key_a_live}"},
            )
            assert res_session.status_code == 200
            body = res_session.json()
            access_token = body["access_token"]
            assert isinstance(access_token, str) and access_token.startswith("ps_sess_")
            assert body["token_type"] == "bearer"
            assert isinstance(body["expires_in"], int) and body["expires_in"] > 0
            assert body["tenant_id"] == str(harness.tenant_a_id)
            assert body["mode"] == "live"

            session_headers = {"Authorization": f"Bearer {access_token}"}

            res_me = await client.get("/v1/admin/auth/me", headers=session_headers)
            assert res_me.status_code == 200
            me_body = res_me.json()
            assert me_body["tenant_id"] == str(harness.tenant_a_id)
            assert me_body["mode"] == "live"

            res_payments = await client.get("/v1/admin/payments", headers=session_headers)
            assert res_payments.status_code == 200
            assert res_payments.json()["total"] == 0

            # Jeton altéré d'un caractère -> HTTP 401
            flipped = "A" if access_token[-1] != "A" else "B"
            tampered_headers = {"Authorization": f"Bearer {access_token[:-1] + flipped}"}
            assert (await client.get("/v1/admin/auth/me", headers=tampered_headers)).status_code == 401
            assert (await client.get("/v1/admin/payments", headers=tampered_headers)).status_code == 401
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_m01_test_api_key_cannot_read_live_payments_on_admin_endpoint(tmp_path: Path) -> None:
    """@brief Vérifie M-01 : une clé `ps_test_` appelant `GET /v1/admin/payments?mode=live` reçoit total=0."""
    harness = await _build_harness(tmp_path)
    try:
        async with harness.session_factory() as db:
            live_payment = Payment(
                tenant_id=harness.tenant_a_id,
                idempotency_key="m01-live-only-pay",
                mode="live",
                amount=45000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                status="SUCCEEDED",
                provider="wave",
                provider_reference="ref_live_secret",
            )
            db.add(live_payment)
            await db.commit()
            live_payment_id = str(live_payment.id)

        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers_test = {"Authorization": f"Bearer {harness.api_key_a_test}"}
            res = await client.get("/v1/admin/payments?mode=live", headers=headers_test)
            assert res.status_code == 200
            body = res.json()
            assert body["total"] == 0
            assert body["items"] == []
            assert live_payment_id not in res.text
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_m02_idempotency_key_conflict_across_test_and_live_modes(tmp_path: Path) -> None:
    """@brief Vérifie M-02 : réutiliser la même Idempotency-Key en test puis en live retourne HTTP 409."""
    harness = await _build_harness(tmp_path)
    idem_key = "m02-cross-mode-key-01"
    payload: dict[str, Any] = {
        "amount": 10000,
        "currency": "XOF",
        "country": "BJ",
        "payment_method": "mobile_money",
        "description": "Test conflit inter-modes M-02",
        "return_url": "https://merchant.example.com/return",
    }

    try:
        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            res_test = await client.post(
                "/v1/payments",
                headers={
                    "Authorization": f"Bearer {harness.api_key_a_test}",
                    "Idempotency-Key": idem_key,
                },
                json=payload,
            )
            assert res_test.status_code == 201
            assert res_test.json()["mode"] == "test"

            res_live = await client.post(
                "/v1/payments",
                headers={
                    "Authorization": f"Bearer {harness.api_key_a_live}",
                    "Idempotency-Key": idem_key,
                },
                json=payload,
            )
            assert res_live.status_code == 409
            assert res_live.json()["detail"]["code"] == "IDEMPOTENCY_CONFLICT"
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


async def test_m01_minor_idempotency_key_over_128_chars_returns_400(tmp_path: Path) -> None:
    """@brief Vérifie m-01 : `POST /v1/payments` avec `Idempotency-Key` de 129 caractères retourne HTTP 400."""
    harness = await _build_harness(tmp_path)
    oversized_key = "k" * 129
    payload: dict[str, Any] = {
        "amount": 10000,
        "currency": "XOF",
        "country": "BJ",
        "payment_method": "mobile_money",
        "description": "Test longueur Idempotency-Key m-01",
        "return_url": "https://merchant.example.com/return",
    }

    try:
        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.post(
                "/v1/payments",
                headers={
                    "Authorization": f"Bearer {harness.api_key_a_live}",
                    "Idempotency-Key": oversized_key,
                },
                json=payload,
            )
            assert res.status_code == 400
            assert res.json()["detail"]["code"] == "INVALID_REQUEST"
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()


def test_h01_s05_redact_sensitive_text_masks_ps_sess_tokens() -> None:
    """@brief Vérifie H-01 (S-05) : `redact_sensitive_text` masque totalement les jetons `ps_sess_`."""
    for raw in ("token=ps_sess_abc123.sig_xyz", "session ps_sess_abc123.sig_xyz"):
        masked = redact_sensitive_text(raw)
        assert "ps_sess_" not in masked
        assert "abc123" not in masked
        assert "sig_xyz" not in masked


async def test_h02_m01_test_key_cannot_escalate_to_live_api_keys_payments_or_providers(
    tmp_path: Path,
) -> None:
    """@brief Vérifie H-02 (M-01) : une clé `ps_test_` ne peut ni créer de clé live ni toucher le live."""
    harness = await _build_harness(tmp_path)
    try:
        async with harness.session_factory() as db:
            live_payment = Payment(
                tenant_id=harness.tenant_a_id,
                idempotency_key="h02-live-pay-protected",
                mode="live",
                amount=50000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                status="SUCCEEDED",
                provider="wave",
                provider_reference="ref_h02_live",
            )
            db.add(live_payment)
            await db.commit()
            live_payment_id = live_payment.id

        transport = httpx.ASGITransport(app=harness.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers_test = {"Authorization": f"Bearer {harness.api_key_a_test}"}

            # 1. Création d'une clé ps_live_ avec une clé ps_test_ -> HTTP 403
            res_key = await client.post(
                "/v1/admin/api-keys",
                headers=headers_test,
                json={"name": "Tentative Escalade Live", "mode": "live"},
            )
            assert res_key.status_code == 403

            # 2. Lecture d'un paiement live avec une clé ps_test_ -> HTTP 404
            res_get = await client.get(f"/v1/payments/{live_payment_id}", headers=headers_test)
            assert res_get.status_code == 404

            # 3. Remboursement d'un paiement live avec une clé ps_test_ -> HTTP 404
            res_refund = await client.post(
                f"/v1/payments/{live_payment_id}/refund",
                headers={**headers_test, "Idempotency-Key": "h02-refund-escalation"},
                json={"reason": "tentative_escalade"},
            )
            assert res_refund.status_code == 404

            # 4. Modification d'un provider live avec une clé ps_test_ -> HTTP 403
            res_provider = await client.put(
                "/v1/admin/providers/wave",
                headers=headers_test,
                json={
                    "mode": "live",
                    "credentials": {"secret_key": "sk_live_hijack_0000"},
                    "priority": 1,
                    "supported_countries": ["BJ"],
                },
            )
            assert res_provider.status_code == 403

        # Vérifier en base qu'aucun effet de bord n'a affecté le paiement live
        async with harness.session_factory() as verify_db:
            persisted = await verify_db.get(Payment, live_payment_id)
            assert persisted is not None and persisted.status == "SUCCEEDED"
    finally:
        await harness.container.http_client.aclose()
        await harness.engine.dispose()
