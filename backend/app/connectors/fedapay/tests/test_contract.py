"""@brief Tests de contrat TDD (RED) pour le connecteur OSS FedaPay."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import cast

import httpx
import pytest
import respx

from app.application.plugin_loader import parse_manifest_file
from app.domain import entities
from app.domain.ports import BasePaymentProvider
from tests.contract_suite import assert_provider_contract, assert_provider_runtime_contract

FEDAPAY_DIR = Path(__file__).resolve().parents[1]
SANDBOX_BASE_URL = "https://sandbox-api.fedapay.com/v1"
LIVE_BASE_URL = "https://api.fedapay.com/v1"


def _sample_credentials() -> dict[str, str]:
    """@brief Retourne un jeu d'identifiants sandbox factices conformes à FedaPay.

    @return Dictionnaire contenant `secret_key` et `webhook_secret`.
    """
    return {
        "secret_key": "sk_sandbox_fedapay_demo_001",
        "webhook_secret": "whsec_fedapay_demo_001",
    }


def _sign_fedapay_payload(raw_body: bytes, signing_key: str, timestamp: int) -> str:
    """@brief Calcule l'en-tête `X-FEDAPAY-SIGNATURE` au format `t=<ts>,s=<hmac_sha256>`.

    @param raw_body Charge utile brute exacte (`bytes`).
    @param signing_key Secret webhook FedaPay.
    @param timestamp Horodatage Unix en secondes.
    @return Valeur formatée pour `X-FEDAPAY-SIGNATURE`.
    """
    signed_payload = f"{timestamp}.".encode("ascii") + raw_body
    digest = hmac.new(signing_key.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={timestamp},s={digest}"


def _load_fedapay_provider(http_client: httpx.AsyncClient) -> BasePaymentProvider:
    """@brief Charge dynamiquement `fedapay/manifest.yaml` et `fedapay/adapter.py`.

    @param http_client Client HTTP asynchrone `httpx` injecté dans le connecteur.
    @return Instance de connecteur FedaPay implémentant `BasePaymentProvider`.
    @throws AssertionError Si `manifest.yaml`, `adapter.py` ou `create_adapter` est absent.
    """
    manifest_path = FEDAPAY_DIR / "manifest.yaml"
    adapter_path = FEDAPAY_DIR / "adapter.py"

    assert manifest_path.is_file(), f"Manifest manquant pour FedaPay : {manifest_path}"
    assert adapter_path.is_file(), f"Adapter manquant pour FedaPay : {adapter_path}"

    manifest = parse_manifest_file(manifest_path)
    spec = importlib.util.spec_from_file_location("payswitch_connector_fedapay_test", adapter_path)
    assert spec is not None and spec.loader is not None, f"Module FedaPay introuvable : {adapter_path}"

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    factory = getattr(module, "create_adapter", None)
    assert callable(factory), "Le fichier fedapay/adapter.py doit exposer create_adapter(manifest, **deps)."
    typed_factory = cast(Callable[..., BasePaymentProvider], factory)
    return typed_factory(manifest=manifest, http_client=http_client)


async def test_fedapay_manifest_and_full_contract_with_two_step_create() -> None:
    """@brief Valide le manifest, `create_payment` en 2 appels et le contrat complet FedaPay."""
    creds = _sample_credentials()
    now_ts = int(time.time())
    webhook_payload = {
        "name": "transaction.approved",
        "entity": {
            "id": 12345,
            "reference": "TR-FDP-001",
            "status": "approved",
            "fees": 300,
            "amount_transferred": 14700,
        },
    }
    raw_body = json.dumps(webhook_payload, separators=(",", ":")).encode("utf-8")
    valid_sig = _sign_fedapay_payload(raw_body, creds["webhook_secret"], now_ts)
    forged_sig = _sign_fedapay_payload(raw_body, "whsec_wrong_key", now_ts)

    with respx.mock(assert_all_called=True) as mock_router:
        mock_router.get(f"{SANDBOX_BASE_URL}/currencies").mock(
            return_value=httpx.Response(200, json={"v1/currencies": [{"iso": "XOF"}]})
        )
        tx_route = mock_router.post(f"{SANDBOX_BASE_URL}/transactions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "v1/transaction": {
                        "id": 12345,
                        "reference": "TR-FDP-001",
                        "status": "pending",
                    }
                },
            )
        )
        tok_route = mock_router.post(f"{SANDBOX_BASE_URL}/transactions/12345/token").mock(
            return_value=httpx.Response(
                200,
                json={
                    "token": "fdp_pay_tok_xyz",
                    "url": "https://checkout.fedapay.com/fdp_pay_tok_xyz",
                },
            )
        )
        mock_router.get(f"{SANDBOX_BASE_URL}/transactions/12345").mock(
            return_value=httpx.Response(
                200,
                json={"v1/transaction": {"id": 12345, "status": "approved"}},
            )
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_fedapay_provider(http_client)
            assert provider.manifest.slug == "fedapay"
            assert provider.manifest.supports_refund is False
            assert getattr(provider.manifest, "requires_webhook_verification", None) is False
            assert_provider_contract(provider)

            result = await assert_provider_runtime_contract(
                provider,
                credentials=creds,
                mode="test",
                amount=15000,
                currency="XOF",
                country="BJ",
                payment_method="mobile_money",
                webhook_raw_body=raw_body,
                webhook_headers={"X-FEDAPAY-SIGNATURE": valid_sig},
                invalid_webhook_headers={"X-FEDAPAY-SIGNATURE": forged_sig},
                expected_provider_reference="12345",
                expected_webhook_status="SUCCEEDED",
                expected_refund_result=False,
            )

            assert tx_route.called
            assert tok_route.called
            assert result.checkout_url == "https://checkout.fedapay.com/fdp_pay_tok_xyz"
            assert result.raw_meta.get("reference") == "TR-FDP-001"
            assert result.raw_meta.get("mode") == "sandbox"


async def test_fedapay_mode_normalization_sandbox_and_live() -> None:
    """@brief Vérifie la normalisation `test`/`sandbox` -> sandbox et `live` -> production."""
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True) as mock_router:
        mock_router.get(f"{SANDBOX_BASE_URL}/currencies").mock(
            return_value=httpx.Response(200, json={"v1/currencies": []})
        )
        mock_router.get(f"{LIVE_BASE_URL}/currencies").mock(
            return_value=httpx.Response(200, json={"v1/currencies": []})
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_fedapay_provider(http_client)
            assert await provider.test_connection(creds, "test") is True
            assert await provider.test_connection(creds, "live") is True
            assert await provider.test_connection(creds, "invalid_mode") is False

            with pytest.raises(ValueError):
                await provider.get_payment_status(creds, "staging", "12345")


async def test_fedapay_get_payment_status_mapping() -> None:
    """@brief Vérifie le mapping complet des statuts FedaPay vers les statuts normalisés."""
    creds = _sample_credentials()
    status_cases = [
        ("pending", "PENDING"),
        ("approved", "SUCCEEDED"),
        ("transferred", "SUCCEEDED"),
        ("declined", "FAILED"),
        ("canceled", "EXPIRED"),
        ("cancelled", "EXPIRED"),
        ("expired", "EXPIRED"),
        ("refunded", "REFUNDED"),
    ]

    with respx.mock(assert_all_called=True) as mock_router:
        for index, (remote_status, _) in enumerate(status_cases, start=100):
            mock_router.get(f"{SANDBOX_BASE_URL}/transactions/{index}").mock(
                return_value=httpx.Response(
                    200,
                    json={"v1/transaction": {"id": index, "status": remote_status}},
                )
            )

        async with httpx.AsyncClient() as http_client:
            provider = _load_fedapay_provider(http_client)
            for index, (_, expected_status) in enumerate(status_cases, start=100):
                mapped = await provider.get_payment_status(creds, "sandbox", str(index))
                assert mapped == expected_status


async def test_fedapay_webhook_signature_anti_replay_and_tamper_rejection() -> None:
    """@brief Vérifie le rejet des signatures forgées, payloads altérés et timestamps > 300s."""
    creds = _sample_credentials()
    now_ts = int(time.time())
    payload = {
        "name": "transaction.approved",
        "entity": {
            "id": 98765,
            "status": "approved",
            "fees": 250,
            "amount_transferred": 9750,
        },
    }
    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    async with httpx.AsyncClient() as http_client:
        provider = _load_fedapay_provider(http_client)

        # Cas nominal valide
        valid_header = _sign_fedapay_payload(raw_body, creds["webhook_secret"], now_ts)
        event = provider.verify_and_parse_webhook(
            creds,
            {"x-fedapay-signature": valid_header},
            raw_body,
        )
        assert event.provider_reference == "98765"
        assert event.new_status == "SUCCEEDED"
        assert event.event_type == "transaction.approved"
        assert event.provider_fee == 250
        assert event.net_amount == 9750

        # Signature forgée
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(
                creds,
                {"X-FEDAPAY-SIGNATURE": f"t={now_ts},s={'0' * 64}"},
                raw_body,
            )

        # Payload altéré d'un octet avec signature initiale
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(
                creds,
                {"X-FEDAPAY-SIGNATURE": valid_header},
                raw_body + b" ",
            )

        # Anti-replay : timestamp expiré (> 300 s) même signé avec la bonne clé
        stale_ts = now_ts - 360
        stale_header = _sign_fedapay_payload(raw_body, creds["webhook_secret"], stale_ts)
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(
                creds,
                {"X-FEDAPAY-SIGNATURE": stale_header},
                raw_body,
            )

        # Anti-replay : timestamp trop dans le futur (> 300 s)
        future_ts = now_ts + 360
        future_header = _sign_fedapay_payload(raw_body, creds["webhook_secret"], future_ts)
        with pytest.raises(ValueError):
            provider.verify_and_parse_webhook(
                creds,
                {"X-FEDAPAY-SIGNATURE": future_header},
                raw_body,
            )


async def test_fedapay_refund_returns_false_without_network_call() -> None:
    """@brief Vérifie que `refund_payment` retourne `False` et valide ses entrées."""
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True):
        async with httpx.AsyncClient() as http_client:
            provider = _load_fedapay_provider(http_client)
            assert provider.manifest.supports_refund is False
            assert await provider.refund_payment(creds, "sandbox", "12345", amount=5000) is False

            with pytest.raises(ValueError):
                await provider.refund_payment(creds, "sandbox", "../12345")
            with pytest.raises(ValueError):
                await provider.refund_payment(creds, "sandbox", "12345", amount=0)


async def test_fedapay_quota_rejection_vs_standard_http_errors() -> None:
    """@brief Vérifie `ProviderQuotaExceededError` sur HTTP 422/400 limite vs exclusion 401/500/429."""
    quota_exc_cls = getattr(entities, "ProviderQuotaExceededError", None)
    assert isinstance(quota_exc_cls, type) and issubclass(quota_exc_cls, Exception), (
        "ProviderQuotaExceededError doit être défini dans app.domain.entities."
    )
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True) as mock_router:
        mock_router.post(f"{SANDBOX_BASE_URL}/transactions").mock(
            side_effect=[
                httpx.Response(422, json={"message": "Plafond de transaction dépassé"}),
                httpx.Response(400, json={"message": "Monthly limit exceeded"}),
                httpx.Response(401, json={"message": "Unauthorized"}),
                httpx.Response(500, json={"message": "Internal server error"}),
                httpx.Response(429, json={"message": "Too many requests"}),
            ]
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_fedapay_provider(http_client)
            for idx in range(2):
                with pytest.raises(quota_exc_cls):
                    await provider.create_payment(
                        creds,
                        "test",
                        amount=15000,
                        currency="XOF",
                        country="BJ",
                        description="Test quota FedaPay",
                        return_url="https://merchant.example.com/return",
                        cancel_url=None,
                        customer={"email": "client@example.com"},
                        idempotency_key=f"idem_fdp_quota_{idx}",
                        webhook_url="https://api.example.com/v1/webhooks/fedapay",
                    )

            for idx in range(3):
                with pytest.raises(RuntimeError) as exc_info:
                    await provider.create_payment(
                        creds,
                        "test",
                        amount=15000,
                        currency="XOF",
                        country="BJ",
                        description="Test exclusion FedaPay",
                        return_url="https://merchant.example.com/return",
                        cancel_url=None,
                        customer={"email": "client@example.com"},
                        idempotency_key=f"idem_fdp_excl_{idx}",
                        webhook_url="https://api.example.com/v1/webhooks/fedapay",
                    )
                assert not isinstance(exc_info.value, quota_exc_cls)
