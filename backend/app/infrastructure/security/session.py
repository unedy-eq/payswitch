"""@brief Primitives de sécurité Admin : hachage scrypt et jetons de session signés HMAC-SHA256."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass

from app.infrastructure.security.entropy import HybridChaosPool, get_entropy_pool

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_SALT_BYTES = 16
_SCRYPT_MAX_N = 1 << 16
_SCRYPT_MAX_R = 16
_SCRYPT_MAX_P = 4
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_MAX_PASSWORD_LENGTH = 1024
_SESSION_PREFIX = "ps_sess_"
_ALLOWED_MODES = frozenset({"test", "live"})


@dataclass(frozen=True)
class AdminSessionClaims:
    """@brief Revendications vérifiées extraites d'un jeton de session Admin `ps_sess_`."""

    tenant_id: uuid.UUID
    mode: str
    exp: int


def _b64url_encode(raw: bytes) -> str:
    """@brief Encode des octets en base64 URL-safe sans padding `=`."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    """@brief Décode une chaîne base64 URL-safe avec ou sans padding `=`."""
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def hash_password(password: str, *, entropy_pool: HybridChaosPool | None = None) -> str:
    """@brief Hache un mot de passe avec `scrypt` (`n=16384, r=8, p=1`) et un sel hybride de 16 octets.

    @param password Mot de passe en clair non vide à dériver.
    @param entropy_pool Pool d'entropie optionnel (par défaut le `HybridChaosPool` global).
    @return Empreinte formatée `scrypt$16384$8$1$<salt_b64>$<hash_b64>`.
    @throws ValueError Si le mot de passe est vide.
    """
    if not password or len(password) > _MAX_PASSWORD_LENGTH:
        raise ValueError("Le mot de passe doit contenir entre 1 et 1024 caractères.")
    pool = entropy_pool or get_entropy_pool()
    salt = pool.get_bytes(_SCRYPT_SALT_BYTES, context=b"payswitch-scrypt-salt-v1")
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64url_encode(salt)}${_b64url_encode(derived)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """@brief Vérifie un mot de passe contre une empreinte `scrypt` en temps constant.

    @param password Mot de passe candidat fourni par l'utilisateur.
    @param stored_hash Empreinte persistée au format `scrypt$<n>$<r>$<p>$<salt_b64>$<hash_b64>`.
    @return `True` si le mot de passe correspond, `False` pour tout échec ou format invalide.
    """
    if not password or len(password) > _MAX_PASSWORD_LENGTH or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False

    try:
        n_param = int(parts[1])
        r_param = int(parts[2])
        p_param = int(parts[3])
        if n_param < 2 or n_param > _SCRYPT_MAX_N or (n_param & (n_param - 1)) != 0:
            return False
        if r_param < 1 or r_param > _SCRYPT_MAX_R or p_param < 1 or p_param > _SCRYPT_MAX_P:
            return False
        salt = _b64url_decode(parts[4])
        expected = _b64url_decode(parts[5])
        if len(salt) < 8 or not (16 <= len(expected) <= 64):
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_param,
            r=r_param,
            p=p_param,
            maxmem=_SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except (ValueError, TypeError, OverflowError, binascii.Error):
        return False

    return hmac.compare_digest(derived, expected)


def create_admin_session_token(
    *, tenant_id: uuid.UUID, mode: str, secret: str, ttl_seconds: int = 3600
) -> str:
    """@brief Génère un jeton de session Admin `ps_sess_<payload>.<sig>` signé par HMAC-SHA256.

    @param tenant_id Identifiant UUID du workspace authentifié.
    @param mode Environnement autorisé (`test` ou `live`).
    @param secret Secret HMAC serveur (`ADMIN_SESSION_SECRET`).
    @param ttl_seconds Durée de validité en secondes (défaut : 3600 s).
    @return Jeton signé au format `ps_sess_<b64url(json)>.<b64url(hmac_sha256)>`.
    @throws ValueError Si le mode est inconnu ou si le secret est vide.
    """
    if mode not in _ALLOWED_MODES:
        raise ValueError("Le mode de session doit être 'test' ou 'live'.")
    if not secret:
        raise ValueError("Le secret de signature de session ne peut pas être vide.")

    exp = int(time.time()) + int(ttl_seconds)
    payload_bytes = json.dumps(
        {"tid": str(tenant_id), "mode": mode, "exp": exp},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    signature = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{_SESSION_PREFIX}{payload_b64}.{_b64url_encode(signature)}"


def verify_admin_session_token(token: str, *, secret: str) -> AdminSessionClaims:
    """@brief Vérifie la signature HMAC-SHA256 (temps constant) et l'expiration d'un jeton `ps_sess_`.

    @param token Jeton brut reçu dans l'en-tête `Authorization: Bearer ...`.
    @param secret Secret HMAC serveur (`ADMIN_SESSION_SECRET`).
    @return Revendications typées `AdminSessionClaims`.
    @throws ValueError Si le préfixe, la signature, le payload ou l'expiration sont invalides.
    """
    if not secret or not token.isascii() or not token.startswith(_SESSION_PREFIX):
        raise ValueError("Format de jeton de session invalide.")

    body = token.removeprefix(_SESSION_PREFIX)
    parts = body.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("Structure de jeton de session invalide.")

    payload_b64, sig_b64 = parts
    expected_sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    expected_sig_b64 = _b64url_encode(expected_sig)
    if not hmac.compare_digest(expected_sig_b64.encode("ascii"), sig_b64.encode("ascii")):
        raise ValueError("Signature de jeton de session invalide.")

    try:
        raw_payload = _b64url_decode(payload_b64)
        data = json.loads(raw_payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise ValueError("Payload de jeton de session illisible.") from exc

    if not isinstance(data, dict):
        raise ValueError("Payload de jeton de session invalide.")

    raw_tid = data.get("tid")
    mode = data.get("mode")
    exp = data.get("exp")
    if not isinstance(raw_tid, str) or mode not in _ALLOWED_MODES:
        raise ValueError("Revendications de session invalides.")
    if isinstance(exp, bool) or not isinstance(exp, int):
        raise ValueError("Horodatage d'expiration de session invalide.")
    if exp <= time.time():
        raise ValueError("Jeton de session expiré.")

    try:
        parsed_tid = uuid.UUID(raw_tid)
    except ValueError as exc:
        raise ValueError("Identifiant tenant de session invalide.") from exc

    return AdminSessionClaims(tenant_id=parsed_tid, mode=mode, exp=exp)
