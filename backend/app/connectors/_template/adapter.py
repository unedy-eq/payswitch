"""@brief Gabarit de référence d'un connecteur PSP Open Source pour PaySwitch."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
from typing import Any

import httpx

from app.domain.entities import (
    NormalizedWebhookEvent,
    ProviderManifest,
    ProviderPaymentResult,
)
from app.domain.ports import BasePaymentProvider
from app.infrastructure.resilience.http_pool import create_strict_ssl_context

SANDBOX_BASE_URL = "https://sandbox.api.example-psp.test/v1"
LIVE_BASE_URL = "https://api.example-psp.test/v1"
DEFAULT_TIMEOUT_SECONDS = 15.0
SIGNATURE_HEADER_NAME = "x-template-signature"
_PROVIDER_REF_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._:-]{0,127}")

VALID_PAYMENT_STATUSES: frozenset[str] = frozenset(
    {"CREATED", "PENDING", "SUCCEEDED", "FAILED", "EXPIRED", "REFUNDED"}
)
VALID_WEBHOOK_STATUSES: frozenset[str] = frozenset(
    {"SUCCEEDED", "FAILED", "EXPIRED", "REFUNDED"}
)


def _validate_provider_reference(provider_reference: str) -> str:
    """@brief Valide qu'une référence PSP respecte une liste blanche stricte sans traversée.

    @param provider_reference Identifiant de transaction renvoyé par le PSP.
    @return Référence nettoyée conforme à la liste blanche autorisée.
    @throws ValueError Si la référence est vide, contient `..` ou hors liste blanche.
    """
    cleaned = provider_reference.strip()
    if ".." in cleaned or _PROVIDER_REF_RE.fullmatch(cleaned) is None:
        raise ValueError("Référence prestataire invalide.")
    return cleaned


def _decode_json_object(response: httpx.Response) -> dict[str, Any] | None:
    """@brief Décode une réponse HTTP en objet JSON dictionnaire de manière sûre.

    @param response Réponse HTTP retournée par le prestataire.
    @return Dictionnaire JSON ou `None` si le corps est malformé ou non objet.
    """
    try:
        data = response.json()
    except (ValueError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _parse_optional_int(value: object, field_name: str) -> int | None:
    """@brief Convertit un entier optionnel issu d'un payload JSON webhook.

    @param value Valeur brute extraite du JSON.
    @param field_name Nom du champ pour le message d'erreur.
    @return Entier validé ou `None` si absent.
    @throws ValueError Si la valeur fournie n'est pas un entier valide.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Champ entier invalide dans le webhook : {field_name}")
    return value


class TemplatePaymentProvider(BasePaymentProvider):
    """@brief Connecteur PSP modèle illustrant le contrat `BasePaymentProvider`."""

    def __init__(
        self,
        manifest: ProviderManifest,
        http_client: httpx.AsyncClient | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        """@brief Initialise le connecteur modèle avec son manifest et son client HTTP.

        @param manifest Métadonnées déclaratives chargées depuis `manifest.yaml`.
        @param http_client Client `httpx.AsyncClient` partagé optionnel.
        @param timeout_seconds Délai maximal en secondes pour les appels HTTP sortants.
        """
        self.manifest = manifest
        self._http_client = http_client
        self._timeout = timeout_seconds

    def _base_url(self, mode: str) -> str:
        """@brief Résout l'URL de base de l'API PSP selon le mode d'exécution.

        @param mode Mode d'exécution (`sandbox` ou `live`).
        @return URL de base sans slash final.
        @throws ValueError Si le mode n'est ni `sandbox` ni `live`.
        """
        normalized_mode = mode.strip().lower()
        if normalized_mode == "sandbox":
            return SANDBOX_BASE_URL
        if normalized_mode == "live":
            return LIVE_BASE_URL
        raise ValueError("Mode de connecteur invalide : attendu 'sandbox' ou 'live'.")

    def _auth_headers(
        self,
        credentials: dict[str, str],
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, str]:
        """@brief Construit les en-têtes d'authentification sans exposer de secrets dans les logs.

        @param credentials Dictionnaire des clés API du marchand.
        @param extra_headers En-têtes HTTP supplémentaires optionnels.
        @return Dictionnaire d'en-têtes HTTP prêt pour `httpx`.
        @throws ValueError Si `api_key` est absente ou vide.
        """
        api_key = credentials.get("api_key", "").strip()
        if not api_key:
            raise ValueError("Clé API requise dans les identifiants du connecteur.")
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)
        return headers

    async def _send_request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """@brief Exécute une requête HTTP asynchrone avec le client injecté ou un client borné.

        @param method Méthode HTTP (`GET`, `POST`).
        @param url URL cible complète.
        @param headers En-têtes HTTP de la requête.
        @param json_body Charge utile JSON optionnelle.
        @return Réponse `httpx.Response`.
        """
        if self._http_client is not None:
            return await self._http_client.request(
                method,
                url,
                headers=headers,
                json=json_body,
                timeout=self._timeout,
            )
        async with httpx.AsyncClient(
            verify=create_strict_ssl_context(),
            timeout=self._timeout,
            follow_redirects=False,
        ) as client:
            return await client.request(
                method,
                url,
                headers=headers,
                json=json_body,
            )

    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Vérifie la validité des identifiants auprès du point de santé du PSP.

        @param credentials Identifiants contenant `api_key`.
        @param mode Mode d'exécution (`sandbox` ou `live`).
        @return `True` si le PSP répond HTTP 200, sinon `False`.
        """
        try:
            url = f"{self._base_url(mode)}/health"
            headers = self._auth_headers(credentials)
            response = await self._send_request("GET", url, headers=headers)
        except (ValueError, httpx.HTTPError):
            return False
        return response.status_code == 200

    async def create_payment(self, credentials: dict[str, str], mode: str, *,
        amount: int, currency: str, country: str, description: str, return_url: str,
        cancel_url: str | None, customer: dict[str, str], idempotency_key: str,
        webhook_url: str, payment_method: str | None = None) -> ProviderPaymentResult:
        """@brief Crée une transaction de paiement chez le PSP et normalise la réponse.

        @param credentials Identifiants contenant `api_key`.
        @param mode Mode d'exécution (`sandbox` ou `live`).
        @param amount Montant entier en plus petite unité monétaire.
        @param currency Code devise ISO 4217.
        @param country Code pays ISO 3166-1 alpha-2.
        @param description Libellé de la transaction.
        @param return_url URL de redirection en cas de succès.
        @param cancel_url URL de redirection en cas d'annulation.
        @param customer Données client transmises au PSP.
        @param idempotency_key Clé d'idempotence unique.
        @param webhook_url URL de notification webhook entrante.
        @param payment_method Méthode de paiement demandée optionnelle.
        @return Résultat `ProviderPaymentResult` normalisé.
        @throws ValueError Si les paramètres ou la réponse PSP sont invalides.
        @throws RuntimeError Si l'API PSP retourne une erreur HTTP.
        """
        if amount <= 0:
            raise ValueError("Le montant du paiement doit être strictement positif.")

        url = f"{self._base_url(mode)}/payments"
        headers = self._auth_headers(credentials, {"Idempotency-Key": idempotency_key})
        payload: dict[str, Any] = {
            "amount": amount,
            "currency": currency.upper(),
            "country": country.upper(),
            "description": description,
            "return_url": return_url,
            "cancel_url": cancel_url,
            "customer": customer,
            "webhook_url": webhook_url,
        }
        if payment_method is not None:
            payload["payment_method"] = payment_method

        response = await self._send_request("POST", url, headers=headers, json_body=payload)
        if response.status_code >= 400:
            raise RuntimeError(f"Échec création paiement PSP (HTTP {response.status_code}).")

        data = _decode_json_object(response)
        if data is None:
            raise ValueError("Réponse de création de paiement PSP invalide.")

        provider_reference = _validate_provider_reference(str(data.get("id", "")))
        status = str(data.get("status", "PENDING")).strip().upper()
        if status not in VALID_PAYMENT_STATUSES:
            raise ValueError(f"Statut de paiement PSP non reconnu : {status}")

        checkout_url_raw = data.get("checkout_url")
        checkout_url = str(checkout_url_raw) if checkout_url_raw is not None else None
        return ProviderPaymentResult(
            provider_reference=provider_reference,
            checkout_url=checkout_url,
            status=status,
            raw_meta={"mode": mode.strip().lower()},
        )

    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Interroge l'API du PSP pour synchroniser le statut courant d'un paiement.

        @param credentials Identifiants contenant `api_key`.
        @param mode Mode d'exécution (`sandbox` ou `live`).
        @param provider_reference Référence transactionnelle du PSP.
        @return Statut normalisé parmi `VALID_PAYMENT_STATUSES`.
        @throws ValueError Si la référence ou le statut renvoyé est invalide.
        @throws RuntimeError Si l'API PSP retourne une erreur HTTP.
        """
        safe_ref = _validate_provider_reference(provider_reference)
        encoded_ref = urllib.parse.quote(safe_ref, safe="")
        url = f"{self._base_url(mode)}/payments/{encoded_ref}"
        headers = self._auth_headers(credentials)

        response = await self._send_request("GET", url, headers=headers)
        if response.status_code >= 400:
            raise RuntimeError(f"Échec synchronisation statut PSP (HTTP {response.status_code}).")

        data = _decode_json_object(response)
        if data is None:
            raise ValueError("Réponse de statut PSP invalide.")

        status = str(data.get("status", "")).strip().upper()
        if status not in VALID_PAYMENT_STATUSES:
            raise ValueError(f"Statut de paiement PSP non reconnu : {status}")
        return status

    def verify_and_parse_webhook(
        self, credentials: dict[str, str], headers: dict[str, str], raw_body: bytes
    ) -> NormalizedWebhookEvent:
        """@brief Vérifie la signature HMAC-SHA256 sur `raw_body` avant de parser le JSON.

        @param credentials Identifiants contenant `webhook_secret`.
        @param headers En-têtes HTTP du webhook entrant.
        @param raw_body Corps brut exact (`bytes`) reçu sur le réseau.
        @return Événement `NormalizedWebhookEvent` validé.
        @throws ValueError Si le secret, la signature ou le payload JSON est invalide.
        """
        if not raw_body:
            raise ValueError("Corps webhook vide.")

        secret = credentials.get("webhook_secret", "")
        if not secret:
            raise ValueError("Secret webhook manquant dans les identifiants.")

        normalized_headers = {key.lower(): value for key, value in headers.items()}
        provided_signature = normalized_headers.get(SIGNATURE_HEADER_NAME, "").strip().lower()
        if not provided_signature:
            raise ValueError("En-tête de signature webhook manquant.")

        expected_signature = hmac.new(
            secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        # Comparaison en temps constant exécutée sur `raw_body` avant tout décodage JSON.
        if not hmac.compare_digest(expected_signature, provided_signature):
            raise ValueError("Signature webhook invalide.")

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Charge utile webhook JSON invalide.") from exc

        if not isinstance(payload, dict):
            raise ValueError("Charge utile webhook attendue sous forme d'objet JSON.")

        provider_reference = _validate_provider_reference(str(payload.get("provider_reference", "")))
        event_type = str(payload.get("event_type", "")).strip()
        new_status = str(payload.get("status", "")).strip().upper()
        if not event_type or new_status not in VALID_WEBHOOK_STATUSES:
            raise ValueError("Champs d'événement webhook manquants ou statut non supporté.")

        raw_event_id_val = payload.get("event_id")
        raw_event_id = str(raw_event_id_val).strip() if raw_event_id_val is not None else None
        provider_fee = _parse_optional_int(payload.get("provider_fee"), "provider_fee")
        net_amount = _parse_optional_int(payload.get("net_amount"), "net_amount")

        return NormalizedWebhookEvent(
            provider_reference=provider_reference,
            new_status=new_status,
            event_type=event_type,
            raw_event_id=raw_event_id or None,
            provider_fee=provider_fee,
            net_amount=net_amount,
        )

    async def refund_payment(
        self, credentials: dict[str, str], mode: str,
        provider_reference: str, amount: int | None = None,
    ) -> bool:
        """@brief Déclenche un remboursement total ou partiel auprès du PSP.

        @param credentials Identifiants contenant `api_key`.
        @param mode Mode d'exécution (`sandbox` ou `live`).
        @param provider_reference Référence transactionnelle du PSP.
        @param amount Montant optionnel à rembourser en plus petite unité monétaire.
        @return `True` si le remboursement est confirmé (`REFUNDED`), sinon `False`.
        @throws ValueError Si la référence est invalide ou si `amount <= 0`.
        """
        safe_ref = _validate_provider_reference(provider_reference)
        if amount is not None and amount <= 0:
            raise ValueError("Le montant de remboursement doit être strictement positif.")

        encoded_ref = urllib.parse.quote(safe_ref, safe="")
        url = f"{self._base_url(mode)}/payments/{encoded_ref}/refunds"
        headers = self._auth_headers(credentials)
        payload: dict[str, Any] = {"amount": amount} if amount is not None else {}

        try:
            response = await self._send_request("POST", url, headers=headers, json_body=payload)
        except httpx.HTTPError:
            return False

        if response.status_code >= 400:
            return False

        data = _decode_json_object(response)
        if data is None:
            return False
        return str(data.get("status", "")).strip().upper() == "REFUNDED"


def create_adapter(manifest: ProviderManifest, **deps: Any) -> BasePaymentProvider:
    """@brief Factory standard appelée par `ProviderRegistry` pour instancier le connecteur.

    @param manifest Métadonnées déclaratives chargées depuis `manifest.yaml`.
    @param deps Dépendances techniques injectées (ex. `http_client`).
    @return Instance de `TemplatePaymentProvider` conforme à `BasePaymentProvider`.
    @throws TypeError Si `http_client` fourni n'est pas un `httpx.AsyncClient`.
    """
    http_client = deps.get("http_client")
    if http_client is not None and not isinstance(http_client, httpx.AsyncClient):
        raise TypeError("http_client doit être une instance de httpx.AsyncClient.")
    return TemplatePaymentProvider(manifest=manifest, http_client=http_client)
