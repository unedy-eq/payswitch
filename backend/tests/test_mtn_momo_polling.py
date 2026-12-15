"""@brief Tests BDD/TDD du polling sécurité pour les paiements MTN MoMo en attente."""

from __future__ import annotations

import base64
import os
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.application.plugin_loader import ProviderRegistry
from app.domain.entities import (
    NormalizedWebhookEvent,
    ProviderManifest,
    ProviderPaymentResult,
)
from app.domain.ports import BasePaymentProvider
from app.infrastructure.config import Settings
from app.infrastructure.persistence.database import Base
from app.infrastructure.persistence.models import Payment, ProviderConfig, Tenant, WebhookDelivery
from app.infrastructure.security.crypto import AesGcmSecretCipher


def _make_cipher() -> AesGcmSecretCipher:
    """@brief Construit un chiffreur AES-256-GCM de test isolé avec clé aléatoire."""
    key_v1 = base64.b64encode(os.urandom(32)).decode("ascii")
    settings = Settings(
        app_env="test",
        master_encryption_key=key_v1,
        master_key_version=1,
        ip_hash_salt="test_ip_salt_at_least_16_chars",
        admin_session_secret="test_admin_session_secret_at_least_32_characters_long",
        entropy_external_enabled=False,
    )
    return AesGcmSecretCipher(settings=settings)


class _StubPollingProvider(BasePaymentProvider):
    """@brief Connecteur PSP factice configurable pour tester le polling de secours."""

    def __init__(
        self,
        slug: str,
        *,
        requires_polling_fallback: bool,
        outcomes: Sequence[str | Exception] = ("SUCCEEDED",),
    ) -> None:
        """@brief Initialise le manifeste et la séquence de réponses ou d'erreurs simulées."""
        self.manifest = ProviderManifest(
            slug=slug,
            display_name=slug.upper(),
            region="Ouest",
            countries=frozenset({"BJ", "CI"}),
            currencies=frozenset({"XOF"}),
            methods=frozenset({"mobile_money"}),
            credentials_schema=(),
            requires_polling_fallback=requires_polling_fallback,
        )
        self._outcomes: list[str | Exception] = list(outcomes)
        self.status_calls: list[tuple[dict[str, str], str, str]] = []

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Retourne toujours True dans le cadre du stub."""
        return True

    async def create_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        **kwargs: Any,
    ) -> ProviderPaymentResult:
        """@brief Retourne un paiement factice en attente."""
        return ProviderPaymentResult("stub_ref", None, "PENDING")

    async def get_payment_status(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
    ) -> str:
        """@brief Enregistre l'appel puis retourne le statut simulé ou lève l'erreur prévue."""
        call_index = len(self.status_calls)
        self.status_calls.append((dict(credentials), mode, provider_reference))
        outcome = self._outcomes[min(call_index, len(self._outcomes) - 1)]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def verify_and_parse_webhook(
        self,
        credentials: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> NormalizedWebhookEvent:
        """@brief Retourne un événement webhook factice pour satisfaire le contrat abstrait."""
        return NormalizedWebhookEvent("stub_ref", "SUCCEEDED", "payment.succeeded")

    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Retourne False dans le cadre du stub."""
        return False


async def _seed_pending_payment(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    cipher: AesGcmSecretCipher,
    provider_slug: str,
    provider_reference: str,
    created_at: datetime,
    mode: str = "live",
) -> tuple[uuid.UUID, uuid.UUID]:
    """@brief Insère un tenant, sa configuration PSP chiffrée et un paiement PENDING en base."""
    async with session_factory() as db:
        tenant = Tenant(
            name=f"Tenant {provider_slug}",
            slug=f"tenant-{provider_slug}-{uuid.uuid4().hex[:8]}",
            webhook_url="https://merchant.example.com/webhooks",
        )
        db.add(tenant)
        await db.flush()

        blob, key_version = cipher.encrypt(
            {"api_key": "mtn_secret_key_test", "subscription_key": "sub_123456"},
            tenant_id=tenant.id,
            provider=provider_slug,
        )
        db.add(
            ProviderConfig(
                tenant_id=tenant.id,
                provider=provider_slug,
                mode=mode,
                encrypted_credentials=blob,
                key_version=key_version,
                masked_hint="****test",
                priority=1,
                supported_countries=["BJ", "CI"],
                is_active=True,
            )
        )
        payment = Payment(
            tenant_id=tenant.id,
            idempotency_key=f"idem-{uuid.uuid4().hex}",
            mode=mode,
            amount=10000,
            currency="XOF",
            country="BJ",
            payment_method="mobile_money",
            status="PENDING",
            provider=provider_slug,
            provider_reference=provider_reference,
            created_at=created_at,
            updated_at=created_at,
        )
        db.add(payment)
        await db.commit()
        return tenant.id, payment.id


def test_polling_schedule_and_is_payment_due_for_poll() -> None:
    """@brief Vérifie les paliers exacts (+15s, +45s, +120s) et l'arrêt dès 3 tentatives."""
    from app.application.poll_pending_payments import POLLING_SCHEDULE_SECONDS, is_payment_due_for_poll

    assert POLLING_SCHEDULE_SECONDS == (15, 45, 120)

    created_at = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    # Avant +15s : jamais éligible
    assert is_payment_due_for_poll(created_at, 0, now=created_at) is False
    assert is_payment_due_for_poll(created_at, 0, now=created_at + timedelta(seconds=14)) is False

    # Palier 1 (+15s, tentative 0)
    assert is_payment_due_for_poll(created_at, 0, now=created_at + timedelta(seconds=15)) is True

    # Entre +15s et +45s (tentative 1 déjà programmée)
    assert is_payment_due_for_poll(created_at, 1, now=created_at + timedelta(seconds=44)) is False
    assert is_payment_due_for_poll(created_at, 1, now=created_at + timedelta(seconds=45)) is True

    # Entre +45s et +120s (tentative 2 déjà programmée)
    assert is_payment_due_for_poll(created_at, 2, now=created_at + timedelta(seconds=119)) is False
    assert is_payment_due_for_poll(created_at, 2, now=created_at + timedelta(seconds=120)) is True

    # Arrêt strict dès 3 tentatives effectuées
    assert is_payment_due_for_poll(created_at, 3, now=created_at + timedelta(seconds=120)) is False
    assert is_payment_due_for_poll(created_at, 3, now=created_at + timedelta(seconds=600)) is False
    assert is_payment_due_for_poll(created_at, 4, now=created_at + timedelta(seconds=3600)) is False


async def test_poller_transitions_pending_payment_and_emits_outbox_delivery() -> None:
    """@brief Un paiement PENDING (>= 15s) sur PSP avec polling fallback passe SUCCEEDED + 1 Outbox."""
    from app.application.poll_pending_payments import PendingPaymentPoller

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    cipher = _make_cipher()
    now = datetime(2026, 6, 1, 12, 0, 20, tzinfo=UTC)
    created_at = now - timedelta(seconds=20)
    tenant_id, payment_id = await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="mtn_momo",
        provider_reference="mtn_ref_001",
        created_at=created_at,
    )

    provider = _StubPollingProvider("mtn_momo", requires_polling_fallback=True, outcomes=("SUCCEEDED",))
    registry = ProviderRegistry()
    registry.register(provider)

    poller = PendingPaymentPoller(session_factory=factory, registry=registry, cipher=cipher)
    processed = await poller.poll_due_payments(now=now)

    assert processed == 1
    assert len(provider.status_calls) == 1
    creds_used, mode_used, ref_used = provider.status_calls[0]
    assert creds_used == {"api_key": "mtn_secret_key_test", "subscription_key": "sub_123456"}
    assert mode_used == "live"
    assert ref_used == "mtn_ref_001"

    async with factory() as verify_db:
        payment = (await verify_db.execute(select(Payment).where(Payment.id == payment_id))).scalar_one()
        assert payment.status == "SUCCEEDED"

        deliveries = (
            await verify_db.execute(select(WebhookDelivery).where(WebhookDelivery.payment_id == payment_id))
        ).scalars().all()
        assert len(deliveries) == 1
        delivery = deliveries[0]
        assert delivery.tenant_id == tenant_id
        assert delivery.event_type == "payment.succeeded"
        assert delivery.status == "QUEUED"
        assert delivery.payload["type"] == "payment.succeeded"

    await engine.dispose()


async def test_poller_ignores_provider_without_polling_fallback() -> None:
    """@brief Un paiement PENDING sur PSP requires_polling_fallback=False n'est jamais interrogé."""
    from app.application.poll_pending_payments import PendingPaymentPoller

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    cipher = _make_cipher()
    now = datetime(2026, 6, 1, 12, 0, 20, tzinfo=UTC)
    created_at = now - timedelta(seconds=20)
    _, payment_id = await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="fedapay",
        provider_reference="feda_ref_001",
        created_at=created_at,
    )

    provider = _StubPollingProvider("fedapay", requires_polling_fallback=False, outcomes=("SUCCEEDED",))
    registry = ProviderRegistry()
    registry.register(provider)

    poller = PendingPaymentPoller(session_factory=factory, registry=registry, cipher=cipher)
    processed = await poller.poll_due_payments(now=now)

    assert processed == 0
    assert len(provider.status_calls) == 0

    async with factory() as verify_db:
        payment = (await verify_db.execute(select(Payment).where(Payment.id == payment_id))).scalar_one()
        assert payment.status == "PENDING"
        deliveries = (await verify_db.execute(select(WebhookDelivery))).scalars().all()
        assert deliveries == []

    await engine.dispose()


async def test_poller_handles_transient_errors_and_stops_after_three_attempts() -> None:
    """@brief Tolère RuntimeError et httpx.HTTPError, incrémente les tentatives et s'arrête après 3 essais."""
    from app.application.poll_pending_payments import PendingPaymentPoller

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    cipher = _make_cipher()
    created_at = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    _, payment_id = await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="mtn_momo",
        provider_reference="mtn_flaky_001",
        created_at=created_at,
    )

    provider = _StubPollingProvider(
        "mtn_momo",
        requires_polling_fallback=True,
        outcomes=(
            RuntimeError("MTN upstream temporary failure"),
            httpx.ConnectError("Network unreachable"),
            RuntimeError("MTN gateway timeout"),
        ),
    )
    registry = ProviderRegistry()
    registry.register(provider)

    poller = PendingPaymentPoller(session_factory=factory, registry=registry, cipher=cipher)

    # Avant +15s : aucun appel
    await poller.poll_due_payments(now=created_at + timedelta(seconds=10))
    assert len(provider.status_calls) == 0

    # Palier 1 (+15s) : RuntimeError capturée sans crash -> 1 tentative comptée
    await poller.poll_due_payments(now=created_at + timedelta(seconds=15))
    assert len(provider.status_calls) == 1

    # Entre +15s et +45s : pas de nouvel appel
    await poller.poll_due_payments(now=created_at + timedelta(seconds=30))
    assert len(provider.status_calls) == 1

    # Palier 2 (+45s) : httpx.HTTPError capturée sans crash -> 2 tentatives comptées
    await poller.poll_due_payments(now=created_at + timedelta(seconds=45))
    assert len(provider.status_calls) == 2

    # Entre +45s et +120s : pas de nouvel appel
    await poller.poll_due_payments(now=created_at + timedelta(seconds=90))
    assert len(provider.status_calls) == 2

    # Palier 3 (+120s) : RuntimeError capturée sans crash -> 3 tentatives comptées
    await poller.poll_due_payments(now=created_at + timedelta(seconds=120))
    assert len(provider.status_calls) == 3

    # Après 3 tentatives (+300s) : arrêt définitif du polling sur ce paiement
    await poller.poll_due_payments(now=created_at + timedelta(seconds=300))
    assert len(provider.status_calls) == 3

    async with factory() as verify_db:
        payment = (await verify_db.execute(select(Payment).where(Payment.id == payment_id))).scalar_one()
        assert payment.status == "PENDING"
        deliveries = (await verify_db.execute(select(WebhookDelivery))).scalars().all()
        assert deliveries == []

    await engine.dispose()


async def test_r01_poller_does_not_starve_recent_payment_behind_exhausted_or_stale_pending_payments() -> None:
    """@brief Régression R-01 : 2 paiements épuisés ou vieux (> 15 min) ne doivent pas affamer un 3e récent."""
    from app.application.poll_pending_payments import PendingPaymentPoller

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    cipher = _make_cipher()

    class _RefAwareProvider(_StubPollingProvider):
        """@brief Stub retournant SUCCEEDED uniquement sur les références récentes ciblées."""

        async def get_payment_status(
            self,
            credentials: dict[str, str],
            mode: str,
            provider_reference: str,
        ) -> str:
            """@brief Enregistre l'appel et simule PENDING sur les anciens, SUCCEEDED sur les récents."""
            self.status_calls.append((dict(credentials), mode, provider_reference))
            if provider_reference.startswith("mtn_recent_"):
                return "SUCCEEDED"
            return "PENDING"

    provider = _RefAwareProvider("mtn_momo", requires_polling_fallback=True)
    registry = ProviderRegistry()
    registry.register(provider)

    # Cas A : 2 paiements ayant épuisé leurs 3 tentatives en mémoire + 1 paiement récent (+20s) avec batch_size=2
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="mtn_momo",
        provider_reference="mtn_exhausted_1",
        created_at=t0,
    )
    await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="mtn_momo",
        provider_reference="mtn_exhausted_2",
        created_at=t0 + timedelta(seconds=1),
    )

    poller = PendingPaymentPoller(session_factory=factory, registry=registry, cipher=cipher)
    for offset_sec in (16, 46, 121):
        await poller.poll_due_payments(now=t0 + timedelta(seconds=offset_sec), batch_size=2)
    assert len(provider.status_calls) == 6

    _, recent_id_1 = await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="mtn_momo",
        provider_reference="mtn_recent_1",
        created_at=t0 + timedelta(seconds=130),
    )

    processed_a = await poller.poll_due_payments(now=t0 + timedelta(seconds=150), batch_size=2)
    assert processed_a == 1
    assert provider.status_calls[-1][2] == "mtn_recent_1"

    async with factory() as verify_db:
        recent_1 = (await verify_db.execute(select(Payment).where(Payment.id == recent_id_1))).scalar_one()
        assert recent_1.status == "SUCCEEDED"
        deliveries_1 = (
            await verify_db.execute(select(WebhookDelivery).where(WebhookDelivery.payment_id == recent_id_1))
        ).scalars().all()
        assert len(deliveries_1) == 1
        assert deliveries_1[0].event_type == "payment.succeeded"

    # Cas B : redémarrage à froid (mémoire vierge), 2 paiements vieux (> 15 min) + 1 récent (+20s)
    now_cold = datetime(2026, 6, 1, 13, 0, 0, tzinfo=UTC)
    await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="mtn_momo",
        provider_reference="mtn_stale_1",
        created_at=now_cold - timedelta(minutes=25),
    )
    await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="mtn_momo",
        provider_reference="mtn_stale_2",
        created_at=now_cold - timedelta(minutes=20),
    )
    _, recent_id_2 = await _seed_pending_payment(
        factory,
        cipher=cipher,
        provider_slug="mtn_momo",
        provider_reference="mtn_recent_2",
        created_at=now_cold - timedelta(seconds=20),
    )

    fresh_poller = PendingPaymentPoller(session_factory=factory, registry=registry, cipher=cipher)
    calls_before_cold = len(provider.status_calls)
    processed_b = await fresh_poller.poll_due_payments(now=now_cold, batch_size=2)

    assert processed_b == 1
    cold_refs = [call[2] for call in provider.status_calls[calls_before_cold:]]
    assert cold_refs == ["mtn_recent_2"]

    async with factory() as verify_db:
        recent_2 = (await verify_db.execute(select(Payment).where(Payment.id == recent_id_2))).scalar_one()
        assert recent_2.status == "SUCCEEDED"
        deliveries_2 = (
            await verify_db.execute(select(WebhookDelivery).where(WebhookDelivery.payment_id == recent_id_2))
        ).scalars().all()
        assert len(deliveries_2) == 1
        assert deliveries_2[0].event_type == "payment.succeeded"

    await engine.dispose()
