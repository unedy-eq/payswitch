"""@brief Tests unitaires Socle v2 : ChaosPool (S-09), AES-256-GCM AAD, ISO 4217 et anti-SSRF (S-04)."""

from __future__ import annotations

import base64
import logging
import os
import ssl
import time
import uuid
from decimal import Decimal

import pytest

from app.domain.currencies import from_minor_units, get_currency_decimals, to_minor_units
from app.infrastructure.config import Settings
from app.infrastructure.resilience.http_pool import create_strict_ssl_context
from app.infrastructure.security.auth import (
    compute_webhook_signature,
    constant_time_equals,
    generate_api_key,
    hash_api_key,
    validate_outbound_webhook_url,
    validate_redirect_url,
)
from app.infrastructure.security.crypto import (
    AesGcmSecretCipher,
    CryptoDecryptionError,
    mask_secret,
)
from app.infrastructure.security.entropy import HybridChaosPool
from app.infrastructure.security.logging_filter import SensitiveDataFilter, redact_sensitive_text


def _make_settings() -> Settings:
    """@brief Construit une configuration de test isolée avec deux versions de clés AES-256."""
    key_v1 = base64.b64encode(os.urandom(32)).decode("ascii")
    key_v2 = base64.b64encode(os.urandom(32)).decode("ascii")
    return Settings(
        app_env="test",
        master_encryption_key=key_v2,
        master_key_version=2,
        previous_encryption_keys={1: key_v1},
        ip_hash_salt="test_ip_salt_at_least_16_chars",
        admin_session_secret="test_admin_session_secret_at_least_32_characters_long",
        entropy_external_enabled=False,
    )


class _BrokenSource:
    """@brief Source d'entropie simulée hors ligne pour tester le repli non bloquant (S-09)."""

    source_name = "broken_offline_source"

    async def collect(self) -> bytes:
        return b""


class _MockQuantumSource:
    """@brief Source d'entropie simulée injectant 32 octets valides."""

    source_name = "mock_qrng"

    async def collect(self) -> bytes:
        return os.urandom(32)


async def test_hybrid_chaos_pool_offline_resilience_and_uniqueness() -> None:
    """@brief Vérifie S-09 : dégradation gracieuse hors ligne (< 50 ms) et tirages uniques."""
    pool = HybridChaosPool()
    pool.register_source(_BrokenSource())
    assert await pool.refresh_external_sources() == 0

    start = time.perf_counter()
    sample_a = pool.get_bytes(32)
    sample_b = pool.get_bytes(32)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert len(sample_a) == 32
    assert len(sample_b) == 32
    assert sample_a != sample_b
    assert elapsed_ms < 50.0

    pool.register_source(_MockQuantumSource())
    assert await pool.refresh_external_sources() == 1


def test_aes_gcm_roundtrip_aad_binding_and_rotation() -> None:
    """@brief Vérifie AES-256-GCM via `SecretCipherPort`, rejet AAD croisé et masquage."""
    cipher = AesGcmSecretCipher(settings=_make_settings())
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    creds = {"secret_key": "sk_test_super_secret_1234", "webhook_secret": "whsec_abc"}

    blob, version = cipher.encrypt(creds, tenant_id=tenant_a, provider="flutterwave")
    assert version == 2
    assert b"sk_test_super_secret_1234" not in blob

    decrypted = cipher.decrypt(blob, key_version=version, tenant_id=tenant_a, provider="flutterwave")
    assert decrypted == creds

    with pytest.raises(CryptoDecryptionError):
        cipher.decrypt(blob, key_version=version, tenant_id=tenant_b, provider="flutterwave")
    with pytest.raises(CryptoDecryptionError):
        cipher.decrypt(blob, key_version=version, tenant_id=tenant_a, provider="fedapay")

    assert mask_secret("sk_test_super_secret_1234") == "****1234"


def test_african_currency_precision_zero_two_three_decimals() -> None:
    """@brief Vérifie les conversions BIGINT exactes pour XOF (0), EUR/NGN (2) et TND millimes (3)."""
    assert get_currency_decimals("XOF") == 0
    assert get_currency_decimals("EUR") == 2
    assert get_currency_decimals("TND") == 3

    assert to_minor_units("15000", "XOF") == 15000
    assert to_minor_units("19.99", "EUR") == 1999
    assert to_minor_units("25.000", "TND") == 25000

    assert from_minor_units(15000, "XOF") == Decimal("15000")
    assert from_minor_units(1999, "EUR") == Decimal("19.99")
    assert from_minor_units(25000, "TND") == Decimal("25.000")


def test_api_key_generation_hmac_and_ssrf_protection() -> None:
    """@brief Vérifie clés API SHA-256, HMAC temps constant et blocage SSRF (S-04)."""
    raw_key, prefix, key_hash = generate_api_key("live")
    assert raw_key.startswith("ps_live_")
    assert prefix == raw_key[:14]
    assert constant_time_equals(hash_api_key(raw_key), key_hash)

    sig = compute_webhook_signature(1796985000, b'{"event":"payment.succeeded"}', "whsec_test")
    assert sig.startswith("v1=")
    assert constant_time_equals(
        sig, compute_webhook_signature(1796985000, b'{"event":"payment.succeeded"}', "whsec_test")
    )

    assert validate_outbound_webhook_url("https://merchant.example.com/webhooks/payswitch").startswith("https://")
    for forbidden in (
        "http://merchant.example.com/hook",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/hook",
        "https://10.0.0.5/internal",
    ):
        with pytest.raises(ValueError):
            validate_outbound_webhook_url(forbidden)


def test_tls_strict_context_redirect_guard_and_log_redaction() -> None:
    """@brief Vérifie TLS >= 1.2 strict, rejet HTTP/javascript return_url et masquage logs S-05."""
    ctx = create_strict_ssl_context()
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    assert validate_redirect_url("https://shop.example.com/thanks", require_https=True).startswith("https://")
    for bad in ("javascript:alert(1)", "http://shop.example.com/thanks", "https://user:pass@shop.example.com/"):
        with pytest.raises(ValueError):
            validate_redirect_url(bad, require_https=True)

    masked = redact_sensitive_text("Authorization: Bearer abc.123 secret_key=sk_live_secret99 ps_live_tok123")
    assert "abc.123" not in masked
    assert "sk_live_secret99" not in masked
    assert "ps_live_tok123" not in masked
    rec = logging.LogRecord("test", logging.INFO, __file__, 1, "Bearer topsecret_token_xyz", (), None)
    assert SensitiveDataFilter().filter(rec) is True
    assert "topsecret_token_xyz" not in rec.msg
