"""@file adapter.py
@brief Connecteur PSP Open Source PaySwitch pour CinetPay Checkout v2.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.parse
from typing import Any

import httpx

from app.connectors._shared import (
    DEFAULT_TIMEOUT_SECONDS,
    decode_json_object,
    normalize_connector_mode,
    raise_for_psp_error,
    send_http_request,
    validate_checkout_url,
    validate_injected_http_client,
    validate_provider_reference,
)
from app.domain.entities import (
    NormalizedWebhookEvent,
    ProviderManifest,
    ProviderPaymentResult,
    ProviderTransactionDetails,
)
from app.domain.ports import BasePaymentProvider

CINETPAY_BASE_URL = "https://api-checkout.cinetpay.com/v2"
SIGNATURE_HEADER_NAME = "x-token"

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

_CINETPAY_STATUS_MAP: dict[str, str] = {
    "ACCEPTED": "SUCCEEDED",
    "REFUSED": "FAILED",
    "EXPIRED": "EXPIRED",
    "CANCELLED": "EXPIRED",
    "CANCELED": "EXPIRED",
    "PENDING": "PENDING",
    "WAITING_FOR_CUSTOMER": "PENDING",
    "WAITING_CUSTOMER_TO_VALIDATE": "PENDING",
}

_CHANNEL_MAP: dict[str, str] = {
    "mobile_money": "MOBILE_MONEY",
    "card": "CREDIT_CARD",
}

_HEALTHCHECK_VALID_CODES: frozenset[str] = frozenset({"00", "625", "627", "629", "662"})
_PENDING_CHECK_CODES: frozenset[str] = frozenset({"625", "627", "629", "662"})


def _parse_ipn_payload(raw_body: bytes) -> dict[str, str]:
    """@brief Décode le corps brut IPN CinetPay (`form-urlencoded` ou JSON) sans altérer les valeurs.

    @param raw_body Corps brut exact (`bytes`) reçu sur le webhook.
    @return Dictionnaire champ -> valeur chaîne brute.
    @throws ValueError Si le corps est illisible ou de structure invalide.
    """
    try:
        decoded_text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Corps webhook CinetPay UTF-8 invalide.") from exc

    if decoded_text.lstrip().startswith("{"):
        try:
            json_obj = json.loads(decoded_text)
        except json.JSONDecodeError as exc:
            raise ValueError("Charge utile JSON CinetPay invalide.") from exc
        if not isinstance(json_obj, dict):
            raise ValueError("Objet JSON attendu pour le webhook CinetPay.")
        return {str(k): "" if v is None else str(v) for k, v in json_obj.items()}

    # keep_blank_values=True et aucun .strip() afin de détecter toute altération d'un octet.
    pairs = urllib.parse.parse_qsl(decoded_text, keep_blank_values=True)
    if not pairs:
        raise ValueError("Corps form-urlencoded webhook CinetPay vide ou invalide.")
    return dict(pairs)


class CinetPayPaymentProvider(BasePaymentProvider):
    """@brief Connecteur Open Source CinetPay v2 implémentant `BasePaymentProvider`."""

    def __init__(
        self,
        manifest: ProviderManifest,
        http_client: httpx.AsyncClient | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        """@brief Initialise le connecteur CinetPay v2 avec son manifest et son client HTTP.

        @param manifest Métadonnées déclaratives chargées depuis `manifest.yaml`.
        @param http_client Client `httpx.AsyncClient` partagé optionnel.
        @param timeout_seconds Délai maximal en secondes pour les appels HTTP sortants.
        """
        self.manifest = manifest
        self._http_client = http_client
        self._timeout = timeout_seconds

    @staticmethod
    def _extract_api_credentials(credentials: dict[str, str]) -> tuple[str, str]:
        """@brief Extrait et valide `apikey` et `site_id` requis pour les appels REST v2.

        @param credentials Dictionnaire des identifiants du marchand.
        @return Tuple `(apikey, site_id)`.
        @throws ValueError Si `apikey` ou `site_id` manque.
        """
        apikey = credentials.get("apikey", "").strip()
        site_id = credentials.get("site_id", "").strip()
        if not apikey or not site_id:
            raise ValueError("Les champs `apikey` et `site_id` sont requis pour CinetPay.")
        return apikey, site_id

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Sonde `/v2/payment/check` avec une référence fictive pour valider `apikey`/`site_id`.

        @param credentials Identifiants contenant `apikey` et `site_id`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @return `True` si CinetPay répond un code de transaction absente valide (`625`/`627`/etc.).
        """
        try:
            normalize_connector_mode(mode)
            apikey, site_id = self._extract_api_credentials(credentials)
            response = await send_http_request(
                self._http_client,
                self._timeout,
                "POST",
                f"{CINETPAY_BASE_URL}/payment/check",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                json_body={
                    "apikey": apikey,
                    "site_id": site_id,
                    "transaction_id": "PS-HEALTHCHECK-PROBE",
                },
            )
        except (ValueError, httpx.HTTPError):
            return False

        if response.status_code in {401, 403} or response.status_code >= 500:
            return False
        data = decode_json_object(response)
        if data is None:
            return False
        return str(data.get("code", "")).strip() in _HEALTHCHECK_VALID_CODES

    # @brief Crée une session de paiement CinetPay v2 (POST /v2/payment).
    async def create_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        *,
        amount: int,
        currency: str,
        country: str,
        description: str,
        return_url: str,
        cancel_url: str | None,
        customer: dict[str, str],
        idempotency_key: str,
        webhook_url: str,
        payment_method: str | None = None,
    ) -> ProviderPaymentResult:
        """@brief Crée une session de paiement CinetPay v2 (`POST /v2/payment`).

        @param credentials Identifiants contenant `apikey` et `site_id`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param amount Montant entier (>= 100 et multiple de 5 en XOF/XAF).
        @param currency Code devise ISO 4217.
        @param country Code pays ISO 3166-1 alpha-2.
        @param description Libellé de la transaction.
        @param return_url URL de redirection après paiement.
        @param cancel_url URL d'annulation optionnelle.
        @param customer Coordonnées optionnelles du client.
        @param idempotency_key Clé d'idempotence servant à dériver un `transaction_id` sûr.
        @param webhook_url URL de notification IPN (`notify_url`).
        @param payment_method Méthode optionnelle (`mobile_money` ou `card`).
        @return `ProviderPaymentResult` avec `payment_url` HTTPS et statut `"PENDING"`.
        @throws ValueError Si le montant XOF/XAF ou la réponse CinetPay est invalide.
        @throws RuntimeError Si l'API CinetPay renvoie une erreur HTTP ou métier.
        """
        del country, cancel_url
        normalized_mode = normalize_connector_mode(mode)
        if amount <= 0:
            raise ValueError("Le montant CinetPay doit être strictement positif.")

        curr_upper = currency.strip().upper()
        # Règle métier CinetPay v2 : XOF et XAF doivent être >= 100 et multiples de 5.
        if curr_upper in {"XOF", "XAF"} and (amount < 100 or amount % 5 != 0):
            raise ValueError(f"Montant {curr_upper} invalide pour CinetPay : requis >= 100 et multiple de 5.")

        apikey, site_id = self._extract_api_credentials(credentials)
        tx_digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:24]
        tx_id = f"ps_{tx_digest}"

        channels = "ALL"
        if payment_method is not None:
            channels = _CHANNEL_MAP.get(payment_method.strip().lower(), "ALL")

        payload: dict[str, Any] = {
            "apikey": apikey,
            "site_id": site_id,
            "transaction_id": tx_id,
            "amount": amount,
            "currency": curr_upper,
            "description": description,
            "notify_url": webhook_url,
            "return_url": return_url,
            "channels": channels,
            "lang": "FR",
            "metadata": tx_id,
        }
        if customer.get("first_name"):
            payload["customer_name"] = customer["first_name"]
        if customer.get("last_name"):
            payload["customer_surname"] = customer["last_name"]
        if customer.get("email"):
            payload["customer_email"] = customer["email"]
        if customer.get("phone"):
            payload["customer_phone_number"] = customer["phone"]

        response = await send_http_request(
            self._http_client,
            self._timeout,
            "POST",
            f"{CINETPAY_BASE_URL}/payment",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            json_body=payload,
        )
        if response.status_code >= 400:
            raise_for_psp_error(
                response,
                provider="cinetpay",
                default_message=f"Échec création paiement CinetPay (HTTP {response.status_code}).",
            )

        data = decode_json_object(response)
        if data is None or str(data.get("code", "")).strip() != "201":
            raise_for_psp_error(
                response,
                provider="cinetpay",
                default_message="Création paiement CinetPay refusée par le prestataire.",
                payload=data,
            )
        assert data is not None

        inner_data = data.get("data")
        if not isinstance(inner_data, dict):
            raise ValueError("Champ `data` absent dans la réponse CinetPay.")

        checkout_url = validate_checkout_url(inner_data.get("payment_url"), mode="live")
        return ProviderPaymentResult(
            provider_reference=tx_id,
            checkout_url=checkout_url,
            status="PENDING",
            raw_meta={
                "payment_token": inner_data.get("payment_token"),
                "mode": normalized_mode,
            },
        )

    async def verify_transaction_details(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> ProviderTransactionDetails:
        """@brief Interroge `POST /v2/payment/check` et retourne statut, montant et devise vérifiés.

        @param credentials Identifiants contenant `apikey` et `site_id`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Référence `transaction_id` transmise lors de la création.
        @return Détails normalisés `ProviderTransactionDetails`.
        @throws ValueError Si le mode, la référence ou le statut renvoyé est invalide.
        @throws RuntimeError Si l'API CinetPay renvoie une erreur HTTP ou un code d'échec.
        """
        normalize_connector_mode(mode)
        safe_ref = validate_provider_reference(provider_reference)
        apikey, site_id = self._extract_api_credentials(credentials)

        response = await send_http_request(
            self._http_client,
            self._timeout,
            "POST",
            f"{CINETPAY_BASE_URL}/payment/check",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            json_body={"apikey": apikey, "site_id": site_id, "transaction_id": safe_ref},
        )
        if response.status_code >= 400:
            raise RuntimeError(f"Échec vérification statut CinetPay (HTTP {response.status_code}).")

        data = decode_json_object(response)
        if data is None:
            raise ValueError("Réponse /v2/payment/check CinetPay invalide.")

        code = str(data.get("code", "")).strip()
        if code != "00":
            if code in _PENDING_CHECK_CODES:
                return ProviderTransactionDetails(status="PENDING")
            raise RuntimeError(f"Erreur CinetPay /payment/check (code={code}).")

        inner = data.get("data")
        if not isinstance(inner, dict):
            raise ValueError("Champ `data` absent dans /v2/payment/check CinetPay.")

        raw_status = str(inner.get("status", "")).strip().upper()
        mapped = _CINETPAY_STATUS_MAP.get(raw_status)
        if mapped is None:
            raise ValueError(f"Statut CinetPay non reconnu : {raw_status}")

        raw_amount = inner.get("amount")
        parsed_amount: int | None = None
        if isinstance(raw_amount, int) and not isinstance(raw_amount, bool):
            parsed_amount = raw_amount
        elif isinstance(raw_amount, str) and raw_amount.strip().isascii() and raw_amount.strip().isdigit():
            parsed_amount = int(raw_amount.strip())

        raw_currency = inner.get("currency")
        parsed_currency = (
            raw_currency.strip().upper()
            if isinstance(raw_currency, str) and raw_currency.strip()
            else None
        )
        return ProviderTransactionDetails(
            status=mapped,
            amount=parsed_amount,
            currency=parsed_currency,
        )

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Interroge `POST /v2/payment/check` pour obtenir le statut réel côté CinetPay.

        @param credentials Identifiants contenant `apikey` et `site_id`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Référence `transaction_id` transmise lors de la création.
        @return Statut normalisé (`PENDING`, `SUCCEEDED`, `FAILED`, `EXPIRED`).
        @throws ValueError Si le mode, la référence ou le statut renvoyé est invalide.
        @throws RuntimeError Si l'API CinetPay renvoie une erreur HTTP ou un code d'échec.
        """
        details = await self.verify_transaction_details(credentials, mode, provider_reference)
        return details.status

    # @brief Vérifie x-token HMAC-SHA256 sur 16 champs et retourne new_status='PENDING'.
    def verify_and_parse_webhook(
        self,
        credentials: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> NormalizedWebhookEvent:
        """@brief Vérifie `x-token` HMAC-SHA256 sur 16 champs et retourne `new_status='PENDING'`.

        @param credentials Identifiants contenant `secret_key` et `site_id`.
        @param headers En-têtes HTTP du webhook entrant (`x-token`).
        @param raw_body Corps brut exact (`bytes`) reçu sur le réseau.
        @return Événement normalisé `PENDING` imposant la vérification `/v2/payment/check`.
        @throws ValueError Si `x-token`, `cpm_site_id`, le HMAC ou `cpm_trans_id` est invalide.
        """
        if not raw_body:
            raise ValueError("Corps webhook CinetPay vide.")

        secret_key = credentials.get("secret_key", "")
        if not secret_key:
            raise ValueError("Clé secrète HMAC CinetPay manquante.")

        normalized_headers = {key.lower(): value for key, value in headers.items()}
        provided_token = normalized_headers.get(SIGNATURE_HEADER_NAME, "").strip().lower()
        if not provided_token:
            raise ValueError("En-tête `x-token` CinetPay manquant.")

        fields = _parse_ipn_payload(raw_body)
        if "cpm_site_id" in fields:
            expected_site_id = credentials.get("site_id", "").strip()
            received_site_id = fields.get("cpm_site_id", "")
            # Contrôle en temps constant du site_id pour bloquer les notifications inter-marchands.
            if not expected_site_id or not hmac.compare_digest(
                expected_site_id.encode("utf-8"),
                received_site_id.encode("utf-8"),
            ):
                raise ValueError("Identifiant `cpm_site_id` CinetPay non concordant.")
            canonical = "".join(fields.get(field_name, "") for field_name in CINETPAY_CANONICAL_FIELDS)
            signed_bytes = canonical.encode("utf-8")
        else:
            signed_bytes = raw_body

        expected_token = hmac.new(secret_key.encode("utf-8"), signed_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_token, provided_token):
            raise ValueError("Signature webhook `x-token` CinetPay invalide.")

        provider_reference = validate_provider_reference(
            fields.get("cpm_trans_id") or fields.get("transaction_id") or ""
        )
        # Garde-fou zero-trust : ne jamais valider un paiement sur le seul POST entrant.
        return NormalizedWebhookEvent(
            provider_reference=provider_reference,
            new_status="PENDING",
            event_type="payment.notification_received",
        )

    # @brief Valide les paramètres puis retourne False (remboursement absent de Checkout v2).
    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Valide les paramètres puis retourne `False` (remboursement absent de Checkout v2).

        @param credentials Identifiants marchands CinetPay.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Référence transactionnelle CinetPay.
        @param amount Montant optionnel à rembourser (> 0 si fourni).
        @return Toujours `False` (`supports_refund: false`).
        @throws ValueError Si la référence, le mode ou le montant est invalide.
        """
        del credentials
        normalize_connector_mode(mode)
        validate_provider_reference(provider_reference)
        if amount is not None and amount <= 0:
            raise ValueError("Le montant de remboursement doit être strictement positif.")
        return False


def create_adapter(manifest: ProviderManifest, **deps: Any) -> BasePaymentProvider:
    """@brief Factory standard appelée par `ProviderRegistry` pour instancier CinetPay v2.

    @param manifest Métadonnées déclaratives chargées depuis `manifest.yaml`.
    @param deps Dépendances techniques injectées (`http_client` optionnel).
    @return Instance `CinetPayPaymentProvider` conforme à `BasePaymentProvider`.
    @throws TypeError Si `http_client` n'est pas un `httpx.AsyncClient`.
    """
    http_client = validate_injected_http_client(deps)
    return CinetPayPaymentProvider(manifest=manifest, http_client=http_client)
