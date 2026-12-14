"""@brief Tests de contrat modèles sous `respx` pour le gabarit de connecteur `_template`."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
from collections.abc import Callable
from pathlib import Path
from typing import cast

import httpx
import pytest
import respx

from app.application.plugin_loader import ProviderRegistry, parse_manifest_file
from app.domain.ports import BasePaymentProvider
from tests.contract_suite import assert_provider_contract, assert_provider_runtime_contract

TEMPLATE_DIR = Path(__file__).resolve().parents[1]
SANDBOX_BASE_URL = "https://sandbox.api.example-psp.test/v1"


def _sample_credentials() -> dict[str, str]:
    """@brief Retourne un jeu d'identifiants sandbox factices pour les tests du gabarit.

    @return Dictionnaire conforme au `credentials_schema` de `_template/manifest.yaml`.
    """
    return {
        "api_key": "pk_sandbox_template_demo",
        "webhook_secret": "whsec_template_demo_key",
    }


def _load_template_provider(http_client: httpx.AsyncClient) -> BasePaymentProvider:
    """@brief Charge dynamiquement `_template/manifest.yaml` et `_template/adapter.py`.

    @param http_client Client HTTP asynchrone `httpx` injecté dans le connecteur.
    @return Instance de connecteur implémentant `BasePaymentProvider`.
    @throws AssertionError Si `manifest.yaml`, `adapter.py` ou `create_adapter` est absent.
    """
    manifest_path = TEMPLATE_DIR / "manifest.yaml"
    adapter_path = TEMPLATE_DIR / "adapter.py"

    assert manifest_path.is_file(), f"Manifest manquant dans le gabarit : {manifest_path}"
    assert adapter_path.is_file(), f"Adapter manquant dans le gabarit : {adapter_path}"

    manifest = parse_manifest_file(manifest_path)
    spec = importlib.util.spec_from_file_location("payswitch_connector__template", adapter_path)
    assert spec is not None and spec.loader is not None, f"Module adapter introuvable : {adapter_path}"

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    factory = getattr(module, "create_adapter", None)
    assert callable(factory), "Le fichier _template/adapter.py doit exposer create_adapter(manifest, **deps)."
    typed_factory = cast(Callable[..., BasePaymentProvider], factory)
    return typed_factory(manifest=manifest, http_client=http_client)


def test_template_directory_is_ignored_by_registry_discovery() -> None:
    """@brief Vérifie que `ProviderRegistry.discover_from_directory` ignore le dossier `_template`."""
    assert (TEMPLATE_DIR / "manifest.yaml").is_file(), "Le fichier _template/manifest.yaml doit exister."
    assert (TEMPLATE_DIR / "adapter.py").is_file(), "Le fichier _template/adapter.py doit exister."

    registry = ProviderRegistry()
    registry.discover_from_directory(TEMPLATE_DIR.parent)

    discovered_slugs = registry.list_slugs()
    assert "_template" not in discovered_slugs
    assert "template" not in discovered_slugs


async def test_template_connector_full_contract_with_respx() -> None:
    """@brief Valide le contrat statique et runtime complet de `_template` avec mocks `respx`."""
    creds = _sample_credentials()
    webhook_payload = {
        "event_id": "evt_tpl_001",
        "event_type": "payment.succeeded",
        "provider_reference": "tpl_tx_001",
        "status": "SUCCEEDED",
        "provider_fee": 250,
        "net_amount": 14750,
    }
    raw_body = json.dumps(webhook_payload, separators=(",", ":")).encode("utf-8")
    valid_signature = hmac.new(
        creds["webhook_secret"].encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()

    with respx.mock(assert_all_called=True) as mock_router:
        mock_router.get(f"{SANDBOX_BASE_URL}/health").mock(
            return_value=httpx.Response(200, json={"status": "ok"})
        )
        mock_router.post(f"{SANDBOX_BASE_URL}/payments").mock(
            return_value=httpx.Response(
                201,
                json={
                    "id": "tpl_tx_001",
                    "checkout_url": "https://checkout.example-psp.test/pay/tpl_tx_001",
                    "status": "PENDING",
                },
            )
        )
        mock_router.get(f"{SANDBOX_BASE_URL}/payments/tpl_tx_001").mock(
            return_value=httpx.Response(
                200,
                json={"id": "tpl_tx_001", "status": "SUCCEEDED"},
            )
        )
        mock_router.post(f"{SANDBOX_BASE_URL}/payments/tpl_tx_001/refunds").mock(
            return_value=httpx.Response(
                200,
                json={"id": "tpl_rf_001", "status": "REFUNDED"},
            )
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_template_provider(http_client)
            assert_provider_contract(provider)
            result = await assert_provider_runtime_contract(
                provider,
                credentials=creds,
                mode="sandbox",
                amount=15000,
                webhook_raw_body=raw_body,
                webhook_headers={"X-Template-Signature": valid_signature},
                expected_provider_reference="tpl_tx_001",
                expected_webhook_status="SUCCEEDED",
                expected_refund_result=True,
            )
            assert result.checkout_url == "https://checkout.example-psp.test/pay/tpl_tx_001"


async def test_template_connector_test_connection_returns_false_on_401() -> None:
    """@brief Vérifie que `test_connection` retourne `False` si le PSP répond HTTP 401."""
    creds = _sample_credentials()

    with respx.mock(assert_all_called=True) as mock_router:
        mock_router.get(f"{SANDBOX_BASE_URL}/health").mock(
            return_value=httpx.Response(401, json={"error": "unauthorized"})
        )

        async with httpx.AsyncClient() as http_client:
            provider = _load_template_provider(http_client)
            is_valid = await provider.test_connection(creds, "sandbox")
            assert is_valid is False


async def test_template_connector_rejects_malicious_provider_references() -> None:
    """@brief Vérifie que `get_payment_status` et `refund_payment` rejettent les références injectées."""
    creds = _sample_credentials()
    malicious_refs = ("tx_123#", "tx_123?status=ok", "%2e%2e%2fadmin")

    async with httpx.AsyncClient() as http_client:
        provider = _load_template_provider(http_client)
        for bad_ref in malicious_refs:
            with pytest.raises(ValueError):
                await provider.get_payment_status(creds, "sandbox", bad_ref)
            with pytest.raises(ValueError):
                await provider.refund_payment(creds, "sandbox", bad_ref, amount=1000)
