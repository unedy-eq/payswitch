"""@file adapter.py
@brief Connecteur PSP Open Source PaySwitch pour FedaPay (API REST v1).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.parse
from typing import Any

import httpx

from app.connectors._shared import (
    DEFAULT_TIMEOUT_SECONDS,
    VALID_WEBHOOK_STATUSES,
    decode_json_object,
    normalize_connector_mode,
    parse_optional_int,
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
)
from app.domain.ports import BasePaymentProvider

SANDBOX_BASE_URL = "https://sandbox-api.fedapay.com/v1"
LIVE_BASE_URL = "https://api.fedapay.com/v1"
SIGNATURE_HEADER_NAME = "x-fedapay-signature"
MAX_WEBHOOK_DRIFT_SECONDS = 300

_FEDAPAY_STATUS_MAP: dict[str, str] = {
    "pending": "PENDING",
    "approved": "SUCCEEDED",
    "transferred": "SUCCEEDED",
    "declined": "FAILED",
    "canceled": "EXPIRED",
    "cancelled": "EXPIRED",
    "expired": "EXPIRED",
    "refunded": "REFUNDED",
}


def _map_fedapay_status(raw_status: str) -> str:
    """@brief Convertit un statut brut FedaPay vers le vocabulaire PaySwitch normalisé.

    @param raw_status Chaîne de statut renvoyée par FedaPay.
    @return Statut normalisé (`PENDING`, `SUCCEEDED`, `FAILED`, `EXPIRED` ou `REFUNDED`).
    @throws ValueError Si le statut FedaPay est inconnu.
    """
    mapped = _FEDAPAY_STATUS_MAP.get(raw_status.strip().lower())
    if mapped is None:
        raise ValueError(f"Statut FedaPay non reconnu : {raw_status}")
    return mapped


def _extract_transaction_object(data: dict[str, Any]) -> dict[str, Any]:
    """@brief Extrait l'objet transaction de l'enveloppe `v1/transaction` ou d'un objet plat.

    @param data Dictionnaire JSON décodé de la réponse FedaPay.
    @return Dictionnaire représentant la transaction FedaPay.
    """
    wrapped = data.get("v1/transaction")
    if isinstance(wrapped, dict):
        return wrapped
    return data


def _parse_fedapay_signature(header_value: str) -> tuple[int, str]:
    """@brief Parse l'en-tête `X-FEDAPAY-SIGNATURE` au format strict `t=<ts>,s=<hex>`.

    @param header_value Valeur brute de l'en-tête HTTP de signature.
    @return Tuple `(timestamp_unix, signature_hex_minuscules)`.
    @throws ValueError Si le format, l'horodatage ou la signature hexadécimale est invalide.
    """
    parts: dict[str, str] = {}
    for segment in header_value.split(","):
        cleaned = segment.strip()
        if "=" not in cleaned:
            continue
        key, value = cleaned.split("=", 1)
        parts[key.strip().lower()] = value.strip()

    raw_ts = parts.get("t", "")
    raw_sig = parts.get("s", "").lower()
    if not raw_ts.isascii() or not raw_ts.isdigit() or len(raw_sig) != 64:
        raise ValueError("Format X-FEDAPAY-SIGNATURE invalide.")
    return int(raw_ts), raw_sig


class FedaPayPaymentProvider(BasePaymentProvider):
    """@brief Connecteur Open Source FedaPay implémentant le contrat `BasePaymentProvider`."""

    def __init__(
        self,
        manifest: ProviderManifest,
        http_client: httpx.AsyncClient | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        """@brief Initialise le connecteur FedaPay avec son manifest et son client HTTP.

        @param manifest Métadonnées déclaratives chargées depuis `manifest.yaml`.
        @param http_client Client `httpx.AsyncClient` partagé optionnel.
        @param timeout_seconds Délai maximal en secondes pour les requêtes HTTP.
        """
        self.manifest = manifest
        self._http_client = http_client
        self._timeout = timeout_seconds

    def _base_url(self, mode: str) -> tuple[str, str]:
        """@brief Résout l'URL de base FedaPay et le mode normalisé (`sandbox` ou `live`).

        @param mode Mode transmis (`test`, `sandbox` ou `live`).
        @return Tuple `(base_url, normalized_mode)`.
        @throws ValueError Si le mode est invalide.
        """
        normalized_mode = normalize_connector_mode(mode)
        if normalized_mode == "sandbox":
            return SANDBOX_BASE_URL, normalized_mode
        return LIVE_BASE_URL, normalized_mode

    def _auth_headers(self, credentials: dict[str, str]) -> dict[str, str]:
        """@brief Construit les en-têtes Bearer FedaPay sans exposer la clé secrète.

        @param credentials Dictionnaire contenant `secret_key`.
        @return En-têtes HTTP prêts pour `httpx`.
        @throws ValueError Si `secret_key` est absente ou vide.
        """
        secret_key = credentials.get("secret_key", "").strip()
        if not secret_key:
            raise ValueError("Clé secrète FedaPay requise dans les identifiants.")
        return {
            "Authorization": f"Bearer {secret_key}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Vérifie la validité de la clé secrète via `GET /v1/currencies`.

        @param credentials Identifiants contenant `secret_key`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @return `True` si FedaPay répond HTTP 200, sinon `False`.
        """
        try:
            base_url, _ = self._base_url(mode)
            headers = self._auth_headers(credentials)
            response = await send_http_request(
                self._http_client,
                self._timeout,
                "GET",
                f"{base_url}/currencies",
                headers=headers,
            )
        except (ValueError, httpx.HTTPError):
            return False
        return response.status_code == 200

    # @brief Crée une transaction FedaPay puis génère son lien checkout en 2 appels séquentiels.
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
        """@brief Crée une transaction FedaPay puis génère son lien checkout en 2 appels séquentiels.

        @param credentials Identifiants contenant `secret_key`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param amount Montant entier en plus petite unité monétaire (> 0).
        @param currency Code devise ISO 4217 (`XOF`).
        @param country Code pays ISO 3166-1 alpha-2.
        @param description Libellé de la transaction.
        @param return_url URL de redirection marchande après paiement.
        @param cancel_url URL d'annulation optionnelle (non utilisée par FedaPay v1).
        @param customer Coordonnées optionnelles du client.
        @param idempotency_key Clé d'idempotence transmise dans l'en-tête HTTP.
        @param webhook_url URL webhook (configurée côté compte FedaPay).
        @param payment_method Moyen de paiement optionnel.
        @return `ProviderPaymentResult` avec `provider_reference = str(tx_id)` et `checkout_url`.
        @throws ValueError Si les paramètres ou la réponse FedaPay sont invalides.
        @throws RuntimeError Si l'API FedaPay renvoie une erreur HTTP.
        """
        del cancel_url, webhook_url, payment_method
        if amount <= 0:
            raise ValueError("Le montant FedaPay doit être strictement positif.")

        base_url, normalized_mode = self._base_url(mode)
        headers = self._auth_headers(credentials)
        headers["Idempotency-Key"] = idempotency_key

        customer_payload: dict[str, Any] = {}
        if customer.get("first_name"):
            customer_payload["firstname"] = customer["first_name"]
        if customer.get("last_name"):
            customer_payload["lastname"] = customer["last_name"]
        if customer.get("email"):
            customer_payload["email"] = customer["email"]
        if customer.get("phone"):
            customer_payload["phone_number"] = {
                "number": customer["phone"],
                "country": country.strip().lower(),
            }

        tx_payload: dict[str, Any] = {
            "description": description,
            "amount": amount,
            "currency": {"iso": currency.strip().upper()},
            "callback_url": return_url,
        }
        if customer_payload:
            tx_payload["customer"] = customer_payload

        # Étape 1 : création de la ressource transaction.
        tx_resp = await send_http_request(
            self._http_client,
            self._timeout,
            "POST",
            f"{base_url}/transactions",
            headers=headers,
            json_body=tx_payload,
        )
        if tx_resp.status_code >= 400:
            raise_for_psp_error(
                tx_resp,
                provider="fedapay",
                default_message=f"Échec création transaction FedaPay (HTTP {tx_resp.status_code}).",
            )

        tx_data = decode_json_object(tx_resp)
        if tx_data is None:
            raise ValueError("Réponse création transaction FedaPay invalide.")

        tx_obj = _extract_transaction_object(tx_data)
        tx_id = validate_provider_reference(str(tx_obj.get("id", "")))
        tx_status = _map_fedapay_status(str(tx_obj.get("status", "pending")))
        tx_ref = tx_obj.get("reference")

        # Étape 2 : génération du jeton et de l'URL checkout FedaPay.
        encoded_id = urllib.parse.quote(tx_id, safe="")
        token_resp = await send_http_request(
            self._http_client,
            self._timeout,
            "POST",
            f"{base_url}/transactions/{encoded_id}/token",
            headers=headers,
            json_body={},
        )
        if token_resp.status_code >= 400:
            raise_for_psp_error(
                token_resp,
                provider="fedapay",
                default_message=f"Échec génération token FedaPay (HTTP {token_resp.status_code}).",
            )

        token_data = decode_json_object(token_resp)
        if token_data is None:
            raise ValueError("Réponse génération token FedaPay invalide.")

        checkout_url = validate_checkout_url(token_data.get("url"), mode=normalized_mode)
        raw_meta: dict[str, Any] = {
            "reference": str(tx_ref) if tx_ref is not None else None,
            "token": token_data.get("token"),
            "mode": normalized_mode,
        }
        return ProviderPaymentResult(
            provider_reference=tx_id,
            checkout_url=checkout_url,
            status=tx_status,
            raw_meta=raw_meta,
        )

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Interroge `GET /v1/transactions/{id}` pour synchroniser le statut FedaPay.

        @param credentials Identifiants contenant `secret_key`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Identifiant numérique FedaPay sous forme de chaîne.
        @return Statut normalisé PaySwitch.
        @throws ValueError Si la référence, le mode ou le statut retourné est invalide.
        @throws RuntimeError Si l'API FedaPay renvoie une erreur HTTP.
        """
        base_url, _ = self._base_url(mode)
        safe_ref = validate_provider_reference(provider_reference)
        encoded_ref = urllib.parse.quote(safe_ref, safe="")
        headers = self._auth_headers(credentials)

        response = await send_http_request(
            self._http_client,
            self._timeout,
            "GET",
            f"{base_url}/transactions/{encoded_ref}",
            headers=headers,
        )
        if response.status_code >= 400:
            raise RuntimeError(f"Échec consultation statut FedaPay (HTTP {response.status_code}).")

        data = decode_json_object(response)
        if data is None:
            raise ValueError("Réponse consultation statut FedaPay invalide.")

        tx_obj = _extract_transaction_object(data)
        return _map_fedapay_status(str(tx_obj.get("status", "")))

    # @brief Vérifie X-FEDAPAY-SIGNATURE (t=...,s=...) sur raw_body avec anti-replay 300s.
    def verify_and_parse_webhook(
        self,
        credentials: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> NormalizedWebhookEvent:
        """@brief Vérifie `X-FEDAPAY-SIGNATURE` (`t=...,s=...`) sur `raw_body` avec anti-replay 300s.

        @param credentials Identifiants contenant `webhook_secret`.
        @param headers En-têtes HTTP du webhook entrant.
        @param raw_body Corps brut exact (`bytes`) reçu avant tout parsing JSON.
        @return Événement `NormalizedWebhookEvent` normalisé.
        @throws ValueError Si la signature, l'horodatage (> 300s) ou le JSON est invalide.
        """
        if not raw_body:
            raise ValueError("Corps webhook FedaPay vide.")

        secret = credentials.get("webhook_secret", "")
        if not secret or not secret.strip():
            raise ValueError("Secret webhook FedaPay manquant dans les identifiants.")

        normalized_headers = {key.lower(): value for key, value in headers.items()}
        sig_header = normalized_headers.get(SIGNATURE_HEADER_NAME, "").strip()
        if not sig_header:
            raise ValueError("En-tête X-FEDAPAY-SIGNATURE manquant.")

        timestamp, provided_hex = _parse_fedapay_signature(sig_header)
        # Fenêtre anti-replay stricte de 300 secondes avant vérification cryptographique.
        if abs(int(time.time()) - timestamp) > MAX_WEBHOOK_DRIFT_SECONDS:
            raise ValueError("Horodatage webhook FedaPay hors fenêtre anti-replay (300s).")

        signed_payload = f"{timestamp}.".encode("ascii") + raw_body
        expected_hex = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        # Vérification en temps constant sur les octets bruts avant tout décodage JSON.
        if not hmac.compare_digest(expected_hex, provided_hex):
            raise ValueError("Signature webhook FedaPay invalide.")

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Charge utile JSON webhook FedaPay invalide.") from exc

        if not isinstance(payload, dict):
            raise ValueError("Charge utile webhook FedaPay attendue sous forme d'objet JSON.")

        event_type = str(payload.get("name", "")).strip()
        entity = payload.get("entity")
        if not event_type or not isinstance(entity, dict):
            raise ValueError("Champs `name` ou `entity` manquants dans le webhook FedaPay.")

        provider_reference = validate_provider_reference(str(entity.get("id", "")))
        raw_status = str(entity.get("status") or event_type.rsplit(".", 1)[-1])
        new_status = _map_fedapay_status(raw_status)
        if new_status not in VALID_WEBHOOK_STATUSES:
            raise ValueError(f"Statut webhook FedaPay non terminal : {new_status}")

        raw_event_id_val = payload.get("id")
        raw_event_id = str(raw_event_id_val).strip() if raw_event_id_val is not None else None
        provider_fee = parse_optional_int(entity.get("fees"), "fees")
        net_amount = parse_optional_int(entity.get("amount_transferred"), "amount_transferred")

        return NormalizedWebhookEvent(
            provider_reference=provider_reference,
            new_status=new_status,
            event_type=event_type,
            raw_event_id=raw_event_id or None,
            provider_fee=provider_fee,
            net_amount=net_amount,
        )

    # @brief Valide les paramètres puis retourne False (remboursement absent de l'API v1).
    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Valide les paramètres puis retourne `False` (remboursement absent de l'API v1).

        @param credentials Identifiants marchands FedaPay.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Référence transactionnelle FedaPay.
        @param amount Montant optionnel à rembourser (> 0 si fourni).
        @return Toujours `False` car `supports_refund: false` sur FedaPay v1.
        @throws ValueError Si la référence, le mode ou le montant est invalide.
        """
        del credentials
        self._base_url(mode)
        validate_provider_reference(provider_reference)
        if amount is not None and amount <= 0:
            raise ValueError("Le montant de remboursement doit être strictement positif.")
        return False


def create_adapter(manifest: ProviderManifest, **deps: Any) -> BasePaymentProvider:
    """@brief Factory standard appelée par `ProviderRegistry` pour instancier FedaPay.

    @param manifest Métadonnées déclaratives chargées depuis `manifest.yaml`.
    @param deps Dépendances techniques injectées (`http_client` optionnel).
    @return Instance `FedaPayPaymentProvider` conforme à `BasePaymentProvider`.
    @throws TypeError Si `http_client` n'est pas un `httpx.AsyncClient`.
    """
    http_client = validate_injected_http_client(deps)
    return FedaPayPaymentProvider(manifest=manifest, http_client=http_client)
