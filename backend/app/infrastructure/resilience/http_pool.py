"""@brief Pool HTTP mutualisé (`httpx.AsyncClient`) avec TLS strict et timeouts anti-blocage."""

from __future__ import annotations

import ssl

import httpx


def create_strict_ssl_context() -> ssl.SSLContext:
    """@brief Construit un contexte TLS durci imposant `TLS 1.2` minimum (préférence `TLS 1.3`).

    @return Contexte `ssl.SSLContext` avec vérification stricte des certificats et du hostname.
    """
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


def create_shared_http_client() -> httpx.AsyncClient:
    """@brief Crée le client HTTP asynchrone partagé pour tous les connecteurs PSP et webhooks.

    Timeouts imposés par la spec : `connect=3s`, `read=8s`, `write=5s`, `pool=3s`.
    @return Instance `httpx.AsyncClient` bornée en connexions avec TLS durci sans redirections.
    """
    return httpx.AsyncClient(
        verify=create_strict_ssl_context(),
        timeout=httpx.Timeout(connect=3.0, read=8.0, write=5.0, pool=3.0),
        limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
        follow_redirects=False,
    )
