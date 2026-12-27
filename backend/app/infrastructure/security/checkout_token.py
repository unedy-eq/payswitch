"""@file checkout_token.py
@brief Jetons HMAC-SHA256 signés (`ps_ck_`) pour la mini-page Checkout hébergée KKiaPay.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass

from app.infrastructure.security.auth import validate_redirect_url

_CHECKOUT_PREFIX = "ps_ck_"
_CHECKOUT_HMAC_DOMAIN = b"ps_ck_v1:"
DEFAULT_CHECKOUT_TTL_SECONDS = 900
MAX_CHECKOUT_TTL_SECONDS = 1800


@dataclass(frozen=True)
class CheckoutTokenClaims:
    """@brief Revendications vérifiées extraites d'un jeton checkout signé `ps_ck_`."""

    tenant_id: uuid.UUID
    partner_ref: str
    amount: int
    currency: str
    sandbox: bool
    return_url: str
    cancel_url: str | None
    exp: int


def _b64url_encode(raw: bytes) -> str:
    """@brief Encode des octets bruts en base64 URL-safe sans padding `=`.

    @param raw Séquence d'octets à encoder.
    @return Chaîne ASCII base64url sans padding.
    """
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    """@brief Décode une chaîne base64 URL-safe avec restauration automatique du padding.

    @param encoded Chaîne ASCII base64url.
    @return Octets décodés.
    """
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


# @brief Génère un jeton checkout ps_ck_<payload>.<sig> signé en HMAC-SHA256 sans PII.
def create_checkout_token(
    *,
    tenant_id: uuid.UUID,
    partner_ref: str,
    amount: int,
    currency: str,
    sandbox: bool,
    return_url: str,
    cancel_url: str | None,
    secret: str,
    ttl_seconds: int = DEFAULT_CHECKOUT_TTL_SECONDS,
    require_https: bool = True,
) -> str:
    """@brief Génère un jeton checkout `ps_ck_<payload>.<sig>` signé en HMAC-SHA256 sans PII.

    @param tenant_id Identifiant UUID du marchand propriétaire du paiement.
    @param partner_ref Référence interne provisoire associée au paiement KKiaPay.
    @param amount Montant entier en plus petite unité monétaire (> 0).
    @param currency Code devise ISO 4217 à 3 caractères.
    @param sandbox Indique si le widget doit fonctionner en environnement sandbox.
    @param return_url URL de redirection après paiement validée contre l'Open Redirect.
    @param cancel_url URL de redirection optionnelle en cas d'annulation.
    @param secret Clé HMAC serveur (`ADMIN_SESSION_SECRET`).
    @param ttl_seconds Durée de validité bornée (<= 1800 s ; défaut 900 s).
    @param require_https Impose HTTPS strict sur les URLs de redirection en production.
    @return Jeton signé préfixé par `ps_ck_`.
    @throws ValueError Si un paramètre, le secret, le TTL ou une URL de redirection est invalide.
    """
    if not secret:
        raise ValueError("Le secret de signature checkout ne peut pas être vide.")
    if amount <= 0:
        raise ValueError("Le montant du checkout doit être strictement positif.")
    cleaned_ref = partner_ref.strip()
    if not cleaned_ref or len(cleaned_ref) > 128:
        raise ValueError("La référence partenaire du checkout est invalide.")
    cleaned_currency = currency.strip().upper()
    if len(cleaned_currency) != 3 or not cleaned_currency.isalpha():
        raise ValueError("Code devise checkout invalide.")
    if int(ttl_seconds) > MAX_CHECKOUT_TTL_SECONDS:
        raise ValueError(f"La durée de vie checkout ne peut dépasser {MAX_CHECKOUT_TTL_SECONDS} secondes.")

    safe_return_url = validate_redirect_url(return_url, require_https=require_https)
    safe_cancel_url = (
        validate_redirect_url(cancel_url, require_https=require_https)
        if cancel_url is not None and cancel_url.strip()
        else None
    )

    exp = int(time.time()) + int(ttl_seconds)
    # Domaine cryptographique isolé (ps_ck_) et zéro secret privé ou PII dans les claims.
    payload_bytes = json.dumps(
        {
            "v": 1,
            "tid": str(tenant_id),
            "pid": cleaned_ref,
            "amt": amount,
            "cur": cleaned_currency,
            "sbx": bool(sandbox),
            "ret": safe_return_url,
            "can": safe_cancel_url,
            "exp": exp,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    signature = hmac.new(
        secret.encode("utf-8"),
        _CHECKOUT_HMAC_DOMAIN + payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{_CHECKOUT_PREFIX}{payload_b64}.{_b64url_encode(signature)}"


# @brief Vérifie un jeton ps_ck_ (préfixe, HMAC temps constant, TTL et URLs de retour).
def verify_checkout_token(
    token: str,
    *,
    secret: str,
    require_https: bool = True,
) -> CheckoutTokenClaims:
    """@brief Vérifie un jeton `ps_ck_` (préfixe, HMAC temps constant, TTL et URLs de retour).

    @param token Jeton brut reçu dans l'URL `/v1/checkout/kkiapay/{token}`.
    @param secret Clé HMAC serveur (`ADMIN_SESSION_SECRET`).
    @param require_https Impose HTTPS strict sur les URLs de redirection en production.
    @return Revendications validées `CheckoutTokenClaims`.
    @throws ValueError Si le préfixe, la signature, l'expiration ou les champs sont invalides.
    """
    if not secret or not token.isascii() or not token.startswith(_CHECKOUT_PREFIX):
        raise ValueError("Format de jeton checkout invalide.")

    body = token.removeprefix(_CHECKOUT_PREFIX)
    parts = body.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("Structure de jeton checkout invalide.")

    payload_b64, sig_b64 = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        _CHECKOUT_HMAC_DOMAIN + payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    expected_sig_b64 = _b64url_encode(expected_sig)
    if not hmac.compare_digest(expected_sig_b64.encode("ascii"), sig_b64.encode("ascii")):
        raise ValueError("Signature de jeton checkout invalide.")

    try:
        raw_payload = _b64url_decode(payload_b64)
        data = json.loads(raw_payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise ValueError("Payload de jeton checkout illisible.") from exc

    if not isinstance(data, dict) or data.get("v") != 1:
        raise ValueError("Version ou format de jeton checkout invalide.")

    raw_tid = data.get("tid")
    partner_ref = data.get("pid")
    amount = data.get("amt")
    currency = data.get("cur")
    sandbox = data.get("sbx")
    return_url_raw = data.get("ret")
    cancel_url_raw = data.get("can")
    exp = data.get("exp")

    if not isinstance(raw_tid, str) or not isinstance(partner_ref, str) or not partner_ref.strip():
        raise ValueError("Identifiants de transaction checkout invalides.")
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise ValueError("Montant de jeton checkout invalide.")
    if not isinstance(currency, str) or len(currency.strip()) != 3:
        raise ValueError("Devise de jeton checkout invalide.")
    if not isinstance(sandbox, bool):
        raise ValueError("Indicateur sandbox de jeton checkout invalide.")
    if not isinstance(return_url_raw, str):
        raise ValueError("URL de retour checkout manquante.")
    if cancel_url_raw is not None and not isinstance(cancel_url_raw, str):
        raise ValueError("URL d'annulation checkout invalide.")
    if isinstance(exp, bool) or not isinstance(exp, int):
        raise ValueError("Horodatage d'expiration checkout invalide.")
    if exp <= time.time():
        raise ValueError("Jeton checkout expiré.")

    try:
        parsed_tid = uuid.UUID(raw_tid)
    except ValueError as exc:
        raise ValueError("Identifiant tenant checkout invalide.") from exc

    safe_return_url = validate_redirect_url(return_url_raw, require_https=require_https)
    safe_cancel_url = (
        validate_redirect_url(cancel_url_raw, require_https=require_https)
        if cancel_url_raw is not None and cancel_url_raw.strip()
        else None
    )

    return CheckoutTokenClaims(
        tenant_id=parsed_tid,
        partner_ref=partner_ref.strip(),
        amount=amount,
        currency=currency.strip().upper(),
        sandbox=sandbox,
        return_url=safe_return_url,
        cancel_url=safe_cancel_url,
        exp=exp,
    )
