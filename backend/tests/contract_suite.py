"""@brief Suite de tests de contrat commune que chacun des connecteurs OSS V1 doit respecter."""

from __future__ import annotations

import pytest

from app.domain.entities import NormalizedWebhookEvent, ProviderPaymentResult
from app.domain.ports import BasePaymentProvider

VALID_PAYMENT_STATUSES: frozenset[str] = frozenset(
    {"CREATED", "PENDING", "SUCCEEDED", "FAILED", "EXPIRED", "REFUNDED"}
)
VALID_WEBHOOK_STATUSES: frozenset[str] = frozenset({"SUCCEEDED", "FAILED", "EXPIRED", "REFUNDED"})


def assert_provider_contract(provider: BasePaymentProvider) -> None:
    """@brief Valide statiquement qu'un connecteur respecte les invariants du cœur Open Source.

    @param provider Instance de connecteur découverte via `manifest.yaml` + `adapter.py`.
    @throws AssertionError Si un invariant statique ou la frontière Open-Core est violé.
    """
    manifest = provider.manifest
    assert manifest.slug == manifest.slug.lower().strip()
    assert len(manifest.slug) > 0
    assert len(manifest.display_name) > 0
    assert len(manifest.currencies) > 0
    assert len(manifest.countries) > 0
    assert len(manifest.methods) > 0
    assert provider.provider_name == manifest.slug
    assert not hasattr(provider, "get_balance") or callable(getattr(provider, "get_balance", None)) is False, (
        "Un connecteur OSS ne doit pas exposer de méthode appelable get_balance."
    )
    assert (
        not hasattr(provider, "initiate_payout") or callable(getattr(provider, "initiate_payout", None)) is False
    ), "Un connecteur OSS ne doit pas exposer de méthode appelable initiate_payout."


async def assert_provider_runtime_contract(
    provider: BasePaymentProvider,
    *,
    credentials: dict[str, str],
    webhook_raw_body: bytes,
    webhook_headers: dict[str, str],
    mode: str = "sandbox",
    amount: int = 15000,
    currency: str | None = None,
    country: str | None = None,
    payment_method: str | None = None,
    invalid_webhook_headers: dict[str, str] | None = None,
    expected_provider_reference: str | None = None,
    expected_webhook_status: str | None = None,
    expected_refund_result: bool = True,
) -> ProviderPaymentResult:
    """@brief Valide le contrat d'exécution complet d'un connecteur PSP (5 méthodes + S-03).

    Exécute successivement `assert_provider_contract`, `test_connection`, `create_payment`,
    `get_payment_status`, `verify_and_parse_webhook` (cas nominal, signature forgée et
    `raw_body` altéré d'un octet) puis `refund_payment`.

    @param provider Instance du connecteur implémentant `BasePaymentProvider`.
    @param credentials Dictionnaire des clés API de test conformes au `manifest.yaml`.
    @param webhook_raw_body Corps brut exact (`bytes`) d'un événement webhook signé valide.
    @param webhook_headers En-têtes HTTP contenant la signature webhook valide.
    @param mode Mode d'exécution du connecteur (`sandbox` ou `live`).
    @param amount Montant entier en plus petite unité monétaire utilisé pour le test.
    @param currency Code devise ISO optionnel (déduit du manifest par défaut).
    @param country Code pays ISO optionnel (déduit du manifest par défaut).
    @param payment_method Méthode de paiement optionnelle (déduite du manifest par défaut).
    @param invalid_webhook_headers En-têtes forgés optionnels pour le test de rejet S-03.
    @param expected_provider_reference Référence PSP attendue après `create_payment` si connue.
    @param expected_webhook_status Statut normalisé attendu après parsing du webhook si connu.
    @param expected_refund_result Booléen attendu en retour de `refund_payment`.
    @return Le `ProviderPaymentResult` retourné par `create_payment`.
    @throws AssertionError Si une méthode ne respecte pas le contrat de types ou de sécurité.
    """
    assert_provider_contract(provider)

    resolved_currency = currency or sorted(provider.manifest.currencies)[0]
    first_country = sorted(provider.manifest.countries)[0]
    resolved_country = country or ("BJ" if first_country == "*" else first_country)
    resolved_method = payment_method or sorted(provider.manifest.methods)[0]

    # 1. Vérification de connexion API réelle/mockée
    connected = await provider.test_connection(credentials, mode)
    assert connected is True, "test_connection doit retourner True pour des identifiants valides."

    # 2. Création d'un paiement unifié
    payment_result = await provider.create_payment(
        credentials,
        mode,
        amount=amount,
        currency=resolved_currency,
        country=resolved_country,
        description="PaySwitch contract runtime verification",
        return_url="https://merchant.example.com/return",
        cancel_url="https://merchant.example.com/cancel",
        customer={
            "email": "contract@example.com",
            "phone": "+2290197000000",
            "first_name": "Amina",
            "last_name": "Kone",
        },
        idempotency_key="idem_contract_runtime_001",
        webhook_url="https://api.example.com/v1/webhooks/inbound/contract",
        payment_method=resolved_method,
    )
    assert isinstance(payment_result, ProviderPaymentResult)
    assert isinstance(payment_result.provider_reference, str)
    assert len(payment_result.provider_reference.strip()) > 0
    assert payment_result.status in VALID_PAYMENT_STATUSES
    if expected_provider_reference is not None:
        assert payment_result.provider_reference == expected_provider_reference

    # 3. Synchronisation du statut courant
    current_status = await provider.get_payment_status(
        credentials,
        mode,
        payment_result.provider_reference,
    )
    assert isinstance(current_status, str)
    assert current_status in VALID_PAYMENT_STATUSES

    # 4. S-03 : Vérification webhook sur raw_body brut + rejet signature forgée + altération 1 octet
    assert len(webhook_raw_body) > 0, "webhook_raw_body ne peut pas être vide."
    parsed_event = provider.verify_and_parse_webhook(credentials, webhook_headers, webhook_raw_body)
    assert isinstance(parsed_event, NormalizedWebhookEvent)
    assert len(parsed_event.provider_reference.strip()) > 0
    assert parsed_event.new_status in VALID_WEBHOOK_STATUSES
    assert len(parsed_event.event_type.strip()) > 0
    if expected_webhook_status is not None:
        assert parsed_event.new_status == expected_webhook_status

    with pytest.raises(ValueError):
        provider.verify_and_parse_webhook(credentials, {}, webhook_raw_body)

    forged_headers = (
        invalid_webhook_headers
        if invalid_webhook_headers is not None
        else {header_name: "forged_signature_invalid" for header_name in webhook_headers}
    )
    with pytest.raises(ValueError):
        provider.verify_and_parse_webhook(credentials, forged_headers, webhook_raw_body)

    # Altération d'un seul octet tout en conservant un JSON syntaxiquement valide :
    # prouve que la signature est vérifiée sur `raw_body` avant tout parsing JSON.
    tampered_raw_body = webhook_raw_body + b" "
    with pytest.raises(ValueError):
        provider.verify_and_parse_webhook(credentials, webhook_headers, tampered_raw_body)

    # 5. Remboursement total ou partiel
    refunded = await provider.refund_payment(
        credentials,
        mode,
        payment_result.provider_reference,
        amount=amount,
    )
    assert isinstance(refunded, bool)
    assert refunded is expected_refund_result

    return payment_result
