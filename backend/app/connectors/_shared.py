"""@file _shared.py
@brief Utilitaires communs partagés entre les connecteurs PSP Open Source PaySwitch.
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Any
from urllib.parse import urlparse

import httpx

from app.domain.entities import ProviderQuotaExceededError
from app.infrastructure.resilience.http_pool import create_strict_ssl_context

DEFAULT_TIMEOUT_SECONDS = 15.0
_PROVIDER_REF_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._:-]{0,127}")

VALID_PAYMENT_STATUSES: frozenset[str] = frozenset(
    {"CREATED", "PENDING", "SUCCEEDED", "FAILED", "EXPIRED", "REFUNDED"}
)
VALID_WEBHOOK_STATUSES: frozenset[str] = frozenset(
    {"SUCCEEDED", "FAILED", "EXPIRED", "REFUNDED"}
)


def normalize_connector_mode(mode: str) -> str:
    """@brief Normalise le mode d'exécution (`test`/`sandbox` -> `sandbox`, `live` -> `live`).

    @param mode Chaîne de mode transmise par l'API ou les tests.
    @return Mode normalisé (`"sandbox"` ou `"live"`).
    @throws ValueError Si le mode ne correspond à aucun environnement supporté.
    """
    cleaned = mode.strip().lower()
    if cleaned in {"test", "sandbox"}:
        return "sandbox"
    if cleaned == "live":
        return "live"
    raise ValueError("Mode de connecteur invalide : attendu 'test', 'sandbox' ou 'live'.")


def validate_provider_reference(provider_reference: str) -> str:
    """@brief Valide qu'une référence PSP respecte une liste blanche stricte sans traversée.

    @param provider_reference Identifiant de transaction renvoyé par le prestataire.
    @return Référence nettoyée conforme au motif autorisé.
    @throws ValueError Si la référence est vide, contient `..` ou des caractères interdits.
    """
    cleaned = provider_reference.strip()
    if ".." in cleaned or _PROVIDER_REF_RE.fullmatch(cleaned) is None:
        raise ValueError("Référence prestataire invalide.")
    return cleaned


def decode_json_object(response: httpx.Response) -> dict[str, Any] | None:
    """@brief Décode une réponse HTTP en objet dictionnaire JSON de manière sûre.

    @param response Réponse HTTP retournée par le prestataire.
    @return Dictionnaire JSON ou `None` si le corps est invalide ou non objet.
    """
    try:
        data = response.json()
    except (ValueError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def parse_optional_int(value: object, field_name: str) -> int | None:
    """@brief Convertit un champ entier optionnel issu d'un payload JSON webhook ou API.

    @param value Valeur brute extraite du JSON.
    @param field_name Nom du champ pour diagnostiquer les rejets.
    @return Entier validé ou `None` si absent.
    @throws ValueError Si la valeur fournie est un booléen ou non entière.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Champ entier invalide : {field_name}")
    return value


def validate_checkout_url(raw_url: object, *, mode: str) -> str:
    """@brief Valide l'URL de paiement renvoyée par un PSP (HTTPS exigé en production).

    @param raw_url Valeur brute de l'URL de checkout retournée par le PSP.
    @param mode Mode normalisé (`"sandbox"` ou `"live"`).
    @return URL nettoyée et sûre.
    @throws ValueError Si l'URL est absente, malformée ou non HTTPS en mode `live`.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("URL de paiement absente dans la réponse du PSP.")
    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)
    allowed_schemes = ("https",) if mode == "live" else ("https", "http")
    if parsed.scheme.lower() not in allowed_schemes or not parsed.hostname:
        raise ValueError("URL de paiement PSP invalide ou non sécurisée.")
    if parsed.username or parsed.password:
        raise ValueError("URL de paiement PSP contenant des identifiants interdits.")
    return cleaned


# @brief Exécute une requête HTTP asynchrone avec client injecté ou client TLS strict borné.
async def send_http_request(
    http_client: httpx.AsyncClient | None,
    timeout_seconds: float,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    json_body: dict[str, Any] | None = None,
) -> httpx.Response:
    """@brief Exécute une requête HTTP asynchrone avec client injecté ou client TLS strict borné.

    @param http_client Client `httpx.AsyncClient` partagé optionnel.
    @param timeout_seconds Délai maximal en secondes.
    @param method Méthode HTTP (`GET`, `POST`, etc.).
    @param url URL cible complète.
    @param headers En-têtes HTTP de la requête.
    @param json_body Charge utile JSON optionnelle.
    @return Réponse `httpx.Response`.
    """
    if http_client is not None:
        return await http_client.request(
            method,
            url,
            headers=headers,
            json=json_body,
            timeout=timeout_seconds,
        )
    async with httpx.AsyncClient(
        verify=create_strict_ssl_context(),
        timeout=timeout_seconds,
        follow_redirects=False,
    ) as client:
        return await client.request(
            method,
            url,
            headers=headers,
            json=json_body,
        )


def validate_injected_http_client(deps: dict[str, Any]) -> httpx.AsyncClient | None:
    """@brief Extrait et valide le client `httpx.AsyncClient` optionnel des dépendances.

    @param deps Dictionnaire de dépendances passé à `create_adapter`.
    @return Instance `httpx.AsyncClient` ou `None`.
    @throws TypeError Si `http_client` fourni n'est pas un `httpx.AsyncClient`.
    """
    http_client = deps.get("http_client")
    if http_client is not None and not isinstance(http_client, httpx.AsyncClient):
        raise TypeError("http_client doit être une instance de httpx.AsyncClient.")
    return http_client


_QUOTA_EXCLUDED_HTTP_STATUSES: frozenset[int] = frozenset({401, 403, 404})
_QUOTA_EXPLICIT_CODES: frozenset[str] = frozenset({"642", "807", "808", "809"})
_QUOTA_EXCLUDED_CODES: frozenset[str] = frozenset(
    {"600", "604", "623", "624", "625", "627", "629", "641", "662"}
)
_QUOTA_PHRASES: tuple[str, ...] = (
    "plafond",
    "quota",
    "amount_too_high",
    "amount too high",
    "transaction limit",
    "daily limit",
    "weekly limit",
    "monthly limit",
    "limit exceeded",
    "limite depassee",
    "limite atteinte",
    "limite solde",
    "montant superieur",
    "superieur au plafond",
    "solde maximum",
)
_QUOTA_FALSE_POSITIVE_PHRASES: tuple[str, ...] = (
    "amount_too_low",
    "amount too low",
    "rate limit",
    "too many requests",
    "unauthorized",
    "invalid_apikey",
    "invalid api key",
)


def _fold_accents(text: str) -> str:
    """@brief Normalise une chaîne en minuscules ASCII sans accents pour comparaison sémantique.

    @param text Texte source retourné par l'API d'un PSP.
    @return Chaîne normalisée sans marques diacritiques.
    """
    normalized = unicodedata.normalize("NFKD", text.strip().lower())
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


# @brief Détermine de façon stricte si un rejet PSP correspond à un dépassement de quota/plafond.
def is_quota_rejection(
    status_code: int | None,
    code: str | None,
    message: str | None,
) -> bool:
    """@brief Détermine de façon stricte si un rejet PSP correspond à un dépassement de quota/plafond.

    Applique un filtrage anti-empoisonnement : exclut les erreurs d'authentification (`401`/`403`),
    serveur (`5xx`), limitation de débit HTTP (`429` nu) et montants trop faibles (`641`).
    Aucune limite numérique en dur n'est utilisée.

    @param status_code Code statut HTTP renvoyé par le prestataire (ou `None`).
    @param code Code d'erreur métier PSP éventuel (ex. `642`, `807`, `808`, `809`).
    @param message Message d'erreur retourné par le prestataire.
    @return `True` uniquement si le rejet provient d'un plafond ou quota financier PSP.
    """
    if status_code is not None and (
        status_code in _QUOTA_EXCLUDED_HTTP_STATUSES or status_code >= 500
    ):
        return False

    cleaned_code = (code or "").strip()
    if cleaned_code in _QUOTA_EXCLUDED_CODES:
        return False
    if cleaned_code in _QUOTA_EXPLICIT_CODES:
        return True

    if status_code is not None and status_code not in {200, 400, 422, 429}:
        return False

    folded_msg = _fold_accents(message or "")
    if not folded_msg:
        return False

    if any(fp in folded_msg for fp in _QUOTA_FALSE_POSITIVE_PHRASES):
        return False

    # Un HTTP 429 sans mot-clé financier explicite est un rate-limit réseau, jamais un quota PSP.
    if status_code == 429 and not any(
        kw in folded_msg for kw in ("plafond", "montant", "solde", "amount", "daily", "weekly", "monthly")
    ):
        return False

    return any(phrase in folded_msg for phrase in _QUOTA_PHRASES)


# @brief Classe une réponse d'erreur PSP et lève ProviderQuotaExceededError ou RuntimeError.
def raise_for_psp_error(
    response: httpx.Response,
    *,
    provider: str,
    default_message: str,
    payload: dict[str, Any] | None = None,
) -> None:
    """@brief Classe une réponse d'erreur PSP et lève `ProviderQuotaExceededError` ou `RuntimeError`.

    @param response Réponse HTTP reçue du prestataire.
    @param provider Slug du prestataire (`fedapay`, `cinetpay`, etc.).
    @param default_message Message d'erreur générique si aucun quota n'est identifié.
    @param payload Objet JSON déjà décodé optionnel.
    @throws ProviderQuotaExceededError Si le PSP signale un quota ou plafond financier dépassé.
    @throws RuntimeError Pour toute autre erreur API standard.
    """
    data = payload if payload is not None else decode_json_object(response)
    raw_code = str(data.get("code", "")).strip() if data else ""
    raw_msg = str(data.get("message") or data.get("description") or "").strip() if data else ""
    if not raw_msg and data and isinstance(data.get("errors"), dict):
        nested_parts = [str(v) for v in data["errors"].values() if v]
        raw_msg = " ".join(nested_parts).strip()

    if is_quota_rejection(response.status_code, raw_code or None, raw_msg or None):
        resolved_code = raw_code or str(response.status_code)
        raise ProviderQuotaExceededError(
            f"Plafond ou quota {provider} dépassé (code={resolved_code}).",
            provider=provider,
            code=resolved_code,
        )
    raise RuntimeError(default_message)
