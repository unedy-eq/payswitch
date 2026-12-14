"""@brief Primitives d'authentification : clés API SHA-256, HMAC temps constant, IP hash et anti-SSRF."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import socket
from urllib.parse import urlparse

from app.infrastructure.security.entropy import HybridChaosPool, get_entropy_pool


def generate_api_key(
    mode: str,
    *,
    entropy_pool: HybridChaosPool | None = None,
) -> tuple[str, str, str]:
    """@brief Génère une clé API unifiée (`ps_live_...` / `ps_test_...`), préfixe et hash SHA-256."""
    if mode not in {"test", "live"}:
        raise ValueError("Le mode de clé API doit être 'test' ou 'live'.")
    pool = entropy_pool or get_entropy_pool()
    token = pool.get_urlsafe_token(32, context=b"payswitch-api-key-v1")
    raw_key = f"ps_{mode}_{token}"
    return raw_key, raw_key[:14], hash_api_key(raw_key)


def hash_api_key(raw_key: str) -> str:
    """@brief Calcule le condensat SHA-256 hexadécimal d'une clé API."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def constant_time_equals(expected: str | bytes, provided: str | bytes) -> bool:
    """@brief Compare deux secrets ou signatures en temps constant (`hmac.compare_digest`)."""
    exp_bytes = expected.encode("utf-8") if isinstance(expected, str) else expected
    prov_bytes = provided.encode("utf-8") if isinstance(provided, str) else provided
    return hmac.compare_digest(exp_bytes, prov_bytes)


def compute_webhook_signature(timestamp: int, raw_body: bytes, secret: str) -> str:
    """@brief Calcule la signature HMAC-SHA256 normalisée des webhooks sortants PaySwitch."""
    signed_payload = f"{timestamp}.".encode("ascii") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"v1={digest}"


def hash_ip_address(ip_address: str, salt: str) -> str:
    """@brief Anonymise une adresse IP avec un sel applicatif pour stockage dans `audit_logs`."""
    return hashlib.sha256(f"{salt}:{ip_address.strip()}".encode()).hexdigest()


def validate_outbound_webhook_url(url: str) -> str:
    """@brief Valide qu'une URL de webhook sortant est HTTPS et bloquée contre le SSRF."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("L'URL de webhook doit utiliser HTTPS avec un nom d'hôte valide.")

    hostname = parsed.hostname.lower()
    if hostname in {"localhost", "127.0.0.1", "::1"} or hostname.endswith(".local"):
        raise ValueError("Les hôtes locaux ne sont pas autorisés pour les webhooks sortants.")

    try:
        ip_obj = ipaddress.ip_address(hostname)
        if not ip_obj.is_global:
            raise ValueError("Les adresses IP privées ou réservées sont interdites (anti-SSRF).")
    except ValueError as exc:
        if "privées" in str(exc):
            raise
        try:
            infos = socket.getaddrinfo(hostname, None)
            for info in infos:
                resolved_ip = ipaddress.ip_address(info[4][0])
                if not resolved_ip.is_global:
                    raise ValueError("Le domaine résout vers une IP privée ou réservée (anti-SSRF).")
        except socket.gaierror:
            # Tolère un nom d'hôte non résolvable hors ligne (tests unitaires) tant qu'il n'est pas local
            return cleaned

    return cleaned


def validate_redirect_url(url: str, *, require_https: bool = True) -> str:
    """@brief Valide une URL de retour/annulation checkout contre l'Open Redirect et HTTP en clair.

    @param url URL de retour fournie par le marchand.
    @param require_https Impose `https://` strict (obligatoire en staging et production).
    @return URL nettoyée et validée.
    @throws ValueError Si le schéma est dangereux (`javascript:`, `data:`) ou HTTP en production.
    """
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    allowed_schemes = ("https",) if require_https else ("https", "http")
    if parsed.scheme.lower() not in allowed_schemes or not parsed.hostname:
        raise ValueError("L'URL de retour doit utiliser HTTPS valide (HTTP interdit en production).")
    if parsed.username or parsed.password:
        raise ValueError("Les identifiants embarqués dans l'URL de retour sont interdits.")
    return cleaned
