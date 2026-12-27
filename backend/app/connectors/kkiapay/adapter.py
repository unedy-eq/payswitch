"""@file adapter.py
@brief Connecteur PSP Open Source PaySwitch pour KKiaPay (widget checkout signé et API REST v1).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.parse
import uuid
from collections.abc import Callable
from typing import Any

import httpx

from app.connectors._shared import (
    DEFAULT_TIMEOUT_SECONDS,
    decode_json_object,
    normalize_connector_mode,
    parse_optional_int,
    send_http_request,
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
from app.infrastructure.security.checkout_token import create_checkout_token

SANDBOX_BASE_URL = "https://api-sandbox.kkiapay.me"
LIVE_BASE_URL = "https://api.kkiapay.me"
SIGNATURE_HEADER_NAME = "x-kkiapay-secret"

_KKIAPAY_STATUS_MAP: dict[str, str] = {
    "SUCCESS": "SUCCEEDED",
    "SUCCEEDED": "SUCCEEDED",
    "COMPLETED": "SUCCEEDED",
    "FAILED": "FAILED",
    "ERROR": "FAILED",
    "PENDING": "PENDING",
    "IN_PROGRESS": "PENDING",
    "REVERTED": "REFUNDED",
    "REFUNDED": "REFUNDED",
}


def _extract_tenant_id_from_webhook_url(webhook_url: str) -> uuid.UUID:
    """@brief Extrait le `tenant_id` UUID final de l'URL webhook ou retourne un UUID neutre.

    @param webhook_url URL de notification entrante générée par PaySwitch.
    @return UUID du tenant si présent en fin de chemin, sinon `uuid.UUID(int=0)`.
    """
    path = urllib.parse.urlparse(webhook_url).path.rstrip("/")
    last_segment = path.rsplit("/", 1)[-1] if path else ""
    try:
        return uuid.UUID(last_segment)
    except ValueError:
        return uuid.UUID(int=0)


def _extract_merchant_reference(payload: dict[str, Any]) -> str | None:
    """@brief Extrait `partnerId` ou `stateData` retourné par KKiaPay pour réconcilier `partner_ref`.

    @param payload Dictionnaire JSON décodé du webhook ou de la réponse statut KKiaPay.
    @return Référence marchande validée ou `None` si absente ou vide.
    """
    raw_partner = payload.get("partnerId")
    raw_ref: object = raw_partner if isinstance(raw_partner, str) and raw_partner.strip() else None
    if raw_ref is None:
        state_data = payload.get("stateData")
        if isinstance(state_data, dict):
            raw_ref = state_data.get("partnerId") or state_data.get("data")
        else:
            raw_ref = state_data
    if raw_ref is None:
        return None
    text = str(raw_ref).strip()
    if not text:
        return None
    return validate_provider_reference(text)


class KKiaPayPaymentProvider(BasePaymentProvider):
    """@brief Connecteur Open Source KKiaPay implémentant `BasePaymentProvider`."""

    def __init__(
        self,
        manifest: ProviderManifest,
        http_client: httpx.AsyncClient | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        checkout_url_builder: Callable[..., str] | None = None,
        checkout_base_url: str | None = None,
        checkout_signing_secret: str | None = None,
    ) -> None:
        """@brief Initialise le connecteur KKiaPay avec ses dépendances de checkout et HTTP.

        @param manifest Métadonnées déclaratives chargées depuis `manifest.yaml`.
        @param http_client Client `httpx.AsyncClient` partagé optionnel.
        @param timeout_seconds Délai maximal en secondes pour les appels HTTP sortants.
        @param checkout_url_builder Fabrique injectée construisant l'URL `/v1/checkout/kkiapay/{token}`.
        @param checkout_base_url URL de base optionnelle utilisée hors conteneur complet.
        @param checkout_signing_secret Secret HMAC optionnel utilisé hors conteneur complet.
        """
        self.manifest = manifest
        self._http_client = http_client
        self._timeout = timeout_seconds
        self._checkout_url_builder = checkout_url_builder
        self._checkout_base_url = checkout_base_url
        self._checkout_signing_secret = checkout_signing_secret

    def _base_url(self, mode: str) -> tuple[str, str]:
        """@brief Résout l'URL de base KKiaPay et le mode normalisé (`sandbox` ou `live`).

        @param mode Mode transmis (`test`, `sandbox` ou `live`).
        @return Tuple `(base_url, normalized_mode)`.
        @throws ValueError Si le mode est invalide.
        """
        normalized_mode = normalize_connector_mode(mode)
        if normalized_mode == "sandbox":
            return SANDBOX_BASE_URL, normalized_mode
        return LIVE_BASE_URL, normalized_mode

    def _server_headers(self, credentials: dict[str, str]) -> dict[str, str]:
        """@brief Construit les en-têtes serveur KKiaPay sans jamais les exposer côté client.

        @param credentials Identifiants contenant `public_key`, `private_key`, `secret_key`.
        @return Dictionnaire d'en-têtes HTTP pour les appels serveur-à-serveur.
        @throws ValueError Si une des trois clés API est manquante ou vide.
        """
        public_key = credentials.get("public_key", "").strip()
        private_key = credentials.get("private_key", "").strip()
        secret_key = credentials.get("secret_key", "").strip()
        if not public_key or not private_key or not secret_key:
            raise ValueError("Les clés public_key, private_key et secret_key KKiaPay sont requises.")
        return {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-api-key": public_key,
            "x-private-key": private_key,
            "x-secret-key": secret_key,
        }

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Sonde `/api/v1/transactions/status` pour vérifier la validité des clés API.

        @param credentials Identifiants contenant `public_key`, `private_key`, `secret_key`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @return `True` si KKiaPay accepte les clés (HTTP 200/400/404), sinon `False` (401/403/réseau).
        """
        try:
            base_url, _ = self._base_url(mode)
            headers = self._server_headers(credentials)
            response = await send_http_request(
                self._http_client,
                self._timeout,
                "POST",
                f"{base_url}/api/v1/transactions/status",
                headers=headers,
                json_body={"transactionId": "ps-healthcheck-probe"},
            )
        except (ValueError, httpx.HTTPError):
            return False

        if response.status_code in {401, 403}:
            return False
        return response.status_code in {200, 400, 404}

    # @brief Prépare les paramètres publics du widget et génère l'URL de checkout signée.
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
        """@brief Prépare les paramètres publics du widget et génère l'URL de checkout signée.

        @param credentials Identifiants contenant `public_key`.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param amount Montant entier en plus petite unité monétaire (> 0).
        @param currency Code devise ISO 4217 (`XOF`).
        @param country Code pays ISO 3166-1 alpha-2.
        @param description Libellé de la transaction.
        @param return_url URL de retour marchande.
        @param cancel_url URL d'annulation marchande optionnelle.
        @param customer Coordonnées optionnelles du client.
        @param idempotency_key Clé d'idempotence dérivant une référence interne unique `kk_...`.
        @param webhook_url URL webhook entrante (permet d'extraire `tenant_id` si présent).
        @param payment_method Moyen de paiement optionnel.
        @return `ProviderPaymentResult` avec `checkout_url` signée et `widget_params` sans secret.
        @throws ValueError Si le montant, le mode ou `public_key` est invalide.
        """
        del country, description, payment_method
        normalized_mode = normalize_connector_mode(mode)
        if amount <= 0:
            raise ValueError("Le montant KKiaPay doit être strictement positif.")

        public_key = credentials.get("public_key", "").strip()
        if not public_key:
            raise ValueError("La clé publique KKiaPay (`public_key`) est requise.")

        partner_ref = f"kk_{hashlib.sha256(idempotency_key.encode('utf-8')).hexdigest()[:24]}"
        full_name = f"{customer.get('first_name', '')} {customer.get('last_name', '')}".strip()

        # Seule la clé publique est exposée dans widget_params : aucune clé privée ni secret webhook.
        widget_params: dict[str, Any] = {
            "amount": amount,
            "key": public_key,
            "sandbox": normalized_mode == "sandbox",
            "callback": return_url,
            "data": partner_ref,
            "name": full_name,
            "email": customer.get("email", ""),
            "phone": customer.get("phone", ""),
        }

        tenant_id = _extract_tenant_id_from_webhook_url(webhook_url)
        is_sandbox = normalized_mode == "sandbox"
        curr_upper = currency.strip().upper()
        checkout_url: str | None = None

        if self._checkout_url_builder is not None:
            checkout_url = self._checkout_url_builder(
                tenant_id=tenant_id,
                partner_ref=partner_ref,
                amount=amount,
                currency=curr_upper,
                sandbox=is_sandbox,
                return_url=return_url,
                cancel_url=cancel_url,
            )
        elif self._checkout_base_url and self._checkout_signing_secret:
            token = create_checkout_token(
                tenant_id=tenant_id,
                partner_ref=partner_ref,
                amount=amount,
                currency=curr_upper,
                sandbox=is_sandbox,
                return_url=return_url,
                cancel_url=cancel_url,
                secret=self._checkout_signing_secret,
                require_https=(normalized_mode == "live"),
            )
            checkout_url = f"{self._checkout_base_url.rstrip('/')}/v1/checkout/kkiapay/{token}"

        return ProviderPaymentResult(
            provider_reference=partner_ref,
            checkout_url=checkout_url,
            status="PENDING",
            raw_meta={"widget_params": widget_params, "mode": normalized_mode},
        )

    async def verify_transaction_details(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> ProviderTransactionDetails:
        """@brief Interroge `POST /api/v1/transactions/status` et retourne statut, montant, devise et référence.

        @param credentials Identifiants serveur KKiaPay.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Identifiant `transactionId` KKiaPay.
        @return Détails vérifiés `ProviderTransactionDetails`.
        @throws ValueError Si le mode, la référence ou le statut renvoyé est invalide.
        @throws RuntimeError Si l'API KKiaPay renvoie une erreur HTTP.
        """
        base_url, _ = self._base_url(mode)
        safe_ref = validate_provider_reference(provider_reference)
        headers = self._server_headers(credentials)

        response = await send_http_request(
            self._http_client,
            self._timeout,
            "POST",
            f"{base_url}/api/v1/transactions/status",
            headers=headers,
            json_body={"transactionId": safe_ref},
        )
        if response.status_code >= 400:
            raise RuntimeError(f"Échec consultation statut KKiaPay (HTTP {response.status_code}).")

        data = decode_json_object(response)
        if data is None:
            raise ValueError("Réponse statut KKiaPay invalide.")

        raw_status = str(data.get("status", "")).strip().upper()
        mapped = _KKIAPAY_STATUS_MAP.get(raw_status)
        if mapped is None:
            raise ValueError(f"Statut KKiaPay non reconnu : {raw_status}")

        raw_amount = data.get("amount")
        parsed_amount: int | None = None
        if isinstance(raw_amount, int) and not isinstance(raw_amount, bool):
            parsed_amount = raw_amount
        elif isinstance(raw_amount, str) and raw_amount.strip().isascii() and raw_amount.strip().isdigit():
            parsed_amount = int(raw_amount.strip())

        raw_currency = data.get("currency")
        parsed_currency = (
            raw_currency.strip().upper()
            if isinstance(raw_currency, str) and raw_currency.strip()
            else None
        )
        merchant_ref = _extract_merchant_reference(data)
        return ProviderTransactionDetails(
            status=mapped,
            amount=parsed_amount,
            currency=parsed_currency,
            merchant_reference=merchant_ref,
        )

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Interroge `POST /api/v1/transactions/status` pour vérifier le statut KKiaPay.

        @param credentials Identifiants serveur KKiaPay.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Identifiant `transactionId` KKiaPay.
        @return Statut normalisé (`PENDING`, `SUCCEEDED`, `FAILED`, `REFUNDED`).
        @throws ValueError Si le mode, la référence ou le statut renvoyé est invalide.
        @throws RuntimeError Si l'API KKiaPay renvoie une erreur HTTP.
        """
        details = await self.verify_transaction_details(credentials, mode, provider_reference)
        return details.status

    # @brief Vérifie x-kkiapay-secret en temps constant et extrait merchant_reference.
    def verify_and_parse_webhook(
        self,
        credentials: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> NormalizedWebhookEvent:
        """@brief Vérifie `x-kkiapay-secret` en temps constant et extrait `merchant_reference`.

        @param credentials Identifiants contenant `webhook_secret`.
        @param headers En-têtes HTTP du webhook entrant (`x-kkiapay-secret`).
        @param raw_body Corps brut exact (`bytes`) reçu avant décodage JSON.
        @return Événement normalisé avec `provider_reference` et `merchant_reference`.
        @throws ValueError Si le secret, l'en-tête ou le payload JSON est invalide.
        """
        if not raw_body:
            raise ValueError("Corps webhook KKiaPay vide.")

        expected_secret = credentials.get("webhook_secret", "")
        if not expected_secret:
            raise ValueError("Secret webhook KKiaPay manquant dans les identifiants.")

        normalized_headers = {key.lower(): value for key, value in headers.items()}
        provided_secret = normalized_headers.get(SIGNATURE_HEADER_NAME, "").strip()
        if not provided_secret:
            raise ValueError("En-tête `x-kkiapay-secret` manquant.")

        # Comparaison en temps constant exécutée avant le parsing JSON du corps.
        if not hmac.compare_digest(expected_secret.encode("utf-8"), provided_secret.encode("utf-8")):
            raise ValueError("Secret webhook `x-kkiapay-secret` invalide.")

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Charge utile JSON webhook KKiaPay invalide.") from exc

        if not isinstance(payload, dict):
            raise ValueError("Charge utile webhook KKiaPay attendue sous forme d'objet JSON.")

        provider_reference = validate_provider_reference(str(payload.get("transactionId", "")))
        merchant_reference = _extract_merchant_reference(payload)

        event_raw = str(payload.get("event", "")).strip()
        is_payment_success = payload.get("isPaymentSucces")
        if event_raw == "transaction.success" or is_payment_success is True:
            new_status = "SUCCEEDED"
            event_type = event_raw or "transaction.success"
        elif event_raw == "transaction.failed" or is_payment_success is False:
            new_status = "FAILED"
            event_type = event_raw or "transaction.failed"
        elif event_raw == "transaction.reverted":
            new_status = "REFUNDED"
            event_type = event_raw
        else:
            raise ValueError("Événement webhook KKiaPay non supporté ou statut manquant.")

        fees = parse_optional_int(payload.get("fees"), "fees")
        amount = parse_optional_int(payload.get("amount"), "amount")
        net_amount = (amount - fees) if (amount is not None and fees is not None) else None

        return NormalizedWebhookEvent(
            provider_reference=provider_reference,
            new_status=new_status,
            event_type=event_type,
            provider_fee=fees,
            net_amount=net_amount,
            merchant_reference=merchant_reference,
        )

    # @brief Déclenche un remboursement total via POST /api/v1/transactions/revert.
    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Déclenche un remboursement total via `POST /api/v1/transactions/revert`.

        @param credentials Identifiants serveur KKiaPay.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Identifiant `transactionId` KKiaPay à annuler.
        @param amount Montant optionnel (> 0 si fourni ; KKiaPay v1 effectue un revert total).
        @return `True` si le remboursement est confirmé par KKiaPay, sinon `False`.
        @throws ValueError Si le mode, la référence ou le montant est invalide.
        """
        base_url, _ = self._base_url(mode)
        safe_ref = validate_provider_reference(provider_reference)
        if amount is not None and amount <= 0:
            raise ValueError("Le montant de remboursement doit être strictement positif.")
        headers = self._server_headers(credentials)

        try:
            response = await send_http_request(
                self._http_client,
                self._timeout,
                "POST",
                f"{base_url}/api/v1/transactions/revert",
                headers=headers,
                json_body={"transactionId": safe_ref},
            )
        except httpx.HTTPError:
            return False

        if response.status_code >= 400:
            return False

        data = decode_json_object(response)
        if data is None:
            return False
        raw_status = data.get("status")
        if raw_status is True:
            return True
        if isinstance(raw_status, str):
            return raw_status.strip().upper() in {"REVERTED", "REFUNDED", "SUCCESS"}
        return False


def create_adapter(manifest: ProviderManifest, **deps: Any) -> BasePaymentProvider:
    """@brief Factory standard appelée par `ProviderRegistry` pour instancier KKiaPay.

    @param manifest Métadonnées déclaratives chargées depuis `manifest.yaml`.
    @param deps Dépendances techniques (`http_client`, `checkout_url_builder`, etc.).
    @return Instance `KKiaPayPaymentProvider` conforme à `BasePaymentProvider`.
    @throws TypeError Si `http_client` ou `checkout_url_builder` a un type invalide.
    """
    http_client = validate_injected_http_client(deps)
    checkout_url_builder = deps.get("checkout_url_builder")
    if checkout_url_builder is not None and not callable(checkout_url_builder):
        raise TypeError("checkout_url_builder doit être appelable.")

    checkout_base_url = deps.get("checkout_base_url")
    checkout_signing_secret = deps.get("checkout_signing_secret")
    return KKiaPayPaymentProvider(
        manifest=manifest,
        http_client=http_client,
        checkout_url_builder=checkout_url_builder,
        checkout_base_url=str(checkout_base_url) if isinstance(checkout_base_url, str) else None,
        checkout_signing_secret=(
            str(checkout_signing_secret) if isinstance(checkout_signing_secret, str) else None
        ),
    )
