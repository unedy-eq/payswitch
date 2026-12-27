"""@file checkout.py
@brief Mini-page Checkout hébergée KKiaPay sécurisée (CSP à nonce, zéro secret privé, vérif serveur).
"""

from __future__ import annotations

import hmac
import html
import json
import secrets
import uuid
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors._shared import (
    DEFAULT_TIMEOUT_SECONDS,
    decode_json_object,
    normalize_connector_mode,
    parse_optional_int,
    send_http_request,
    validate_provider_reference,
)
from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.deps import get_container
from app.infrastructure.persistence.database import get_db
from app.infrastructure.persistence.models import Payment, ProviderConfig, WebhookDelivery
from app.infrastructure.persistence.state_machine import transition_payment_status
from app.infrastructure.security.auth import hash_ip_address
from app.infrastructure.security.checkout_token import CheckoutTokenClaims, verify_checkout_token
from app.infrastructure.security.crypto import CryptoDecryptionError

router = APIRouter(prefix="/v1/checkout", tags=["checkout"])

_KKIAPAY_SANDBOX_API = "https://api-sandbox.kkiapay.me"
_KKIAPAY_LIVE_API = "https://api.kkiapay.me"
_KKIAPAY_SUCCESS_STATUSES: frozenset[str] = frozenset({"SUCCESS", "SUCCEEDED", "COMPLETED"})


class ConfirmKKiaPayRequest(BaseModel):
    """@brief Charge utile de confirmation côté serveur après retour du widget KKiaPay."""

    transaction_id: str = Field(..., min_length=1, max_length=128)


def _safe_json_for_script(data: dict[str, Any]) -> str:
    """@brief Sérialise un objet JSON en neutralisant les séquences HTML dangereuses.

    @param data Dictionnaire de configuration publique destiné au script inline.
    @return Chaîne JSON sûre pour injection dans une balise `<script>`.
    """
    raw = json.dumps(data, separators=(",", ":"), ensure_ascii=True)
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _build_csp_header(nonce: str) -> str:
    """@brief Construit une politique CSP stricte à nonce dédiée au widget KKiaPay.

    @param nonce Nonce cryptographique unique généré pour la requête courante.
    @return Valeur complète de l'en-tête HTTP `Content-Security-Policy`.
    """
    return (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}' https://cdn.kkiapay.me; "
        "connect-src 'self' https://api.kkiapay.me https://api-sandbox.kkiapay.me https://cdn.kkiapay.me; "
        "frame-src https://*.kkiapay.me; "
        "img-src 'self' https://cdn.kkiapay.me https://*.kkiapay.me data:; "
        f"style-src 'nonce-{nonce}'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )


def _security_headers(nonce: str) -> dict[str, str]:
    """@brief Retourne les en-têtes de sécurité complets pour les pages HTML checkout.

    @param nonce Nonce cryptographique de la réponse.
    @return Dictionnaire d'en-têtes HTTP de sécurité.
    """
    return {
        "Content-Security-Policy": _build_csp_header(nonce),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }


def _render_terminal_html(claims: CheckoutTokenClaims, nonce: str) -> str:
    """@brief Génère une page neutre (< 1 Ko) si le paiement n'est plus en attente.

    @param claims Revendications vérifiées du jeton checkout.
    @param nonce Nonce CSP de la requête courante.
    @return Document HTML échappé prêt à servir.
    """
    safe_return = html.escape(claims.return_url, quote=True)
    return (
        "<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>Paiement - PaySwitch</title>"
        f"<style nonce=\"{nonce}\">body{{font-family:system-ui,sans-serif;margin:0;padding:24px;"
        "background:#f8fafc;color:#0f172a;display:flex;justify-content:center}"
        ".card{max-width:380px;width:100%;background:#fff;border:1px solid #e2e8f0;"
        "border-radius:12px;padding:20px;text-align:center}"
        ".btn{display:inline-block;margin-top:14px;padding:10px 18px;background:#0f172a;"
        "color:#fff;text-decoration:none;border-radius:8px;font-weight:600}</style></head>"
        "<body><main class=\"card\"><h1>Paiement déjà traité ou expiré</h1>"
        "<p>Cette session de paiement n'est plus active.</p>"
        f"<a class=\"btn\" href=\"{safe_return}\">Retourner chez le marchand</a>"
        "</main></body></html>"
    )


def _render_checkout_html(
    *,
    token: str,
    claims: CheckoutTokenClaims,
    public_key: str,
    nonce: str,
) -> str:
    """@brief Génère la mini-page HTML KKiaPay (< 4 Ko, 320px, sans clé privée ni XSS).

    @param token Jeton checkout signé `ps_ck_...`.
    @param claims Revendications validées du jeton checkout.
    @param public_key Clé publique KKiaPay uniquement (`public_key`).
    @param nonce Nonce CSP généré aléatoirement pour cette réponse.
    @return Document HTML complet échappé et neutralisé.
    """
    safe_amount = html.escape(f"{claims.amount} {claims.currency}", quote=True)
    safe_back = html.escape(claims.cancel_url or claims.return_url, quote=True)
    # Seules des données publiques nécessaires au widget sont sérialisées pour le navigateur.
    widget_cfg = _safe_json_for_script(
        {
            "amount": claims.amount,
            "key": public_key,
            "sandbox": claims.sandbox,
            "data": claims.partner_ref,
            "confirmUrl": f"/v1/checkout/kkiapay/{token}/confirm",
            "returnUrl": claims.return_url,
        }
    )
    return (
        "<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>Paiement KKiaPay - PaySwitch</title>"
        f"<style nonce=\"{nonce}\">body{{font-family:system-ui,sans-serif;margin:0;padding:16px;"
        "background:#f8fafc;color:#0f172a;display:flex;justify-content:center;align-items:center;"
        "min-height:92vh}.card{max-width:380px;width:100%;background:#fff;border:1px solid #e2e8f0;"
        "border-radius:12px;padding:22px;box-sizing:border-box;text-align:center}"
        ".amt{font-size:1.5rem;font-weight:700;margin:10px 0 18px}"
        ".btn{width:100%;min-height:46px;border:0;border-radius:8px;background:#0f172a;color:#fff;"
        "font-size:1rem;font-weight:600;cursor:pointer}"
        ".lnk{display:inline-block;margin-top:14px;color:#475569;font-size:.9rem}"
        "#msg{margin-top:12px;font-size:.9rem;color:#334155}</style></head>"
        "<body><main class=\"card\"><h1>Finaliser votre paiement</h1>"
        f"<p class=\"amt\">{safe_amount}</p>"
        "<button id=\"pay-btn\" class=\"btn\" type=\"button\">Payer avec KKiaPay</button>"
        "<p id=\"msg\" aria-live=\"polite\"></p>"
        "<noscript><p>JavaScript est requis pour ouvrir le module KKiaPay.</p></noscript>"
        f"<a class=\"lnk\" href=\"{safe_back}\">Annuler et retourner</a></main>"
        f"<script src=\"https://cdn.kkiapay.me/k.js\" nonce=\"{nonce}\"></script>"
        f"<script nonce=\"{nonce}\">"
        f"(function(){{var c={widget_cfg},b=document.getElementById('pay-btn'),"
        "m=document.getElementById('msg');function launch(){if(typeof openKkiapayWidget!=='function')"
        "{m.textContent='Module KKiaPay indisponible.';return;}openKkiapayWidget({amount:c.amount,"
        "key:c.key,sandbox:c.sandbox,data:c.data});}if(typeof addSuccessListener==='function'){"
        "addSuccessListener(function(r){m.textContent='Vérification en cours...';"
        "fetch(c.confirmUrl,{method:'POST',headers:{'Content-Type':'application/json'},"
        "body:JSON.stringify({transaction_id:String(r&&r.transactionId||'')})})"
        ".then(function(res){if(!res.ok)throw new Error('confirm');return res.json();})"
        ".then(function(d){window.location.assign(d.redirect_url||c.returnUrl);})"
        ".catch(function(){m.textContent='Confirmation serveur en attente.';});});}"
        "if(b){b.addEventListener('click',launch);}})();"
        "</script></body></html>"
    )


def _decode_claims_or_404(token: str, container: RuntimeContainer) -> CheckoutTokenClaims:
    """@brief Valide le jeton checkout `ps_ck_` ou lève une HTTP 404 générique sans fuite.

    @param token Jeton checkout issu du chemin d'URL.
    @param container Conteneur d'exécution portant la configuration de sécurité.
    @return Revendications validées `CheckoutTokenClaims`.
    @throws HTTPException 404 si le jeton est expiré, altéré ou malformé.
    """
    strict_https = container.settings.app_env in {"production", "staging"}
    try:
        return verify_checkout_token(
            token,
            secret=container.settings.admin_session_secret,
            require_https=strict_https,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Session de paiement invalide ou expirée."},
        ) from exc


async def _find_payment_for_checkout(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    partner_ref: str,
) -> Payment | None:
    """@brief Recherche un paiement KKiaPay par `partner_ref` initial ou `_psp_partner_ref` archivé.

    @param db Session SQLAlchemy asynchrone.
    @param tenant_id Identifiant UUID du tenant propriétaire.
    @param partner_ref Référence partenaire encodée dans le jeton `ps_ck_`.
    @return Instance `Payment` trouvée ou `None`.
    """
    pay_stmt = select(Payment).where(
        Payment.tenant_id == tenant_id,
        Payment.provider == "kkiapay",
        Payment.provider_reference == partner_ref,
    )
    payment = (await db.execute(pay_stmt)).scalar_one_or_none()
    if payment is not None:
        return payment

    # Repli portable si provider_reference a été remplacé après confirmation.
    candidates_stmt = select(Payment).where(
        Payment.tenant_id == tenant_id,
        Payment.provider == "kkiapay",
    )
    for candidate in (await db.execute(candidates_stmt)).scalars():
        meta = candidate.metadata_json
        if isinstance(meta, dict) and meta.get("_psp_partner_ref") == partner_ref:
            return candidate
    return None


@router.get("/kkiapay/{token}", response_class=HTMLResponse)
# @brief Affiche la mini-page HTML hébergée du widget KKiaPay avec CSP à nonce stricte.
async def render_kkiapay_checkout(
    token: str,
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    """@brief Affiche la mini-page HTML hébergée du widget KKiaPay avec CSP à nonce stricte.

    @param token Jeton checkout HMAC-SHA256 préfixé `ps_ck_`.
    @param container Conteneur applicatif injecté.
    @param db Session SQLAlchemy asynchrone.
    @return Réponse HTML (< 4 Ko) munie des en-têtes CSP, XFO, nosniff et no-store.
    @throws HTTPException 404 si le jeton, le paiement ou la configuration est introuvable.
    """
    claims = _decode_claims_or_404(token, container)
    payment = await _find_payment_for_checkout(
        db,
        tenant_id=claims.tenant_id,
        partner_ref=claims.partner_ref,
    )
    if payment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Paiement introuvable."},
        )

    nonce = secrets.token_urlsafe(16)
    headers = _security_headers(nonce)
    if payment.status != "PENDING":
        return HTMLResponse(
            content=_render_terminal_html(claims, nonce),
            status_code=status.HTTP_200_OK,
            headers=headers,
        )

    cfg_stmt = select(ProviderConfig).where(
        ProviderConfig.tenant_id == claims.tenant_id,
        ProviderConfig.provider == "kkiapay",
        ProviderConfig.mode == payment.mode,
        ProviderConfig.is_active.is_(True),
    )
    cfg = (await db.execute(cfg_stmt)).scalar_one_or_none()
    if cfg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Configuration KKiaPay introuvable."},
        )

    try:
        creds = container.cipher.decrypt(
            cfg.encrypted_credentials,
            key_version=cfg.key_version,
            tenant_id=claims.tenant_id,
            provider="kkiapay",
        )
    except CryptoDecryptionError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"code": "CONFIGURATION_ERROR", "message": "Configuration prestataire illisible."},
        ) from exc

    public_key = creds.get("public_key", "").strip()
    if not public_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"code": "CONFIGURATION_ERROR", "message": "Clé publique KKiaPay manquante."},
        )

    html_body = _render_checkout_html(
        token=token,
        claims=claims,
        public_key=public_key,
        nonce=nonce,
    )
    return HTMLResponse(content=html_body, status_code=status.HTTP_200_OK, headers=headers)


@router.post("/kkiapay/{token}/confirm")
# @brief Confirme un paiement KKiaPay côté serveur via /api/v1/transactions/status.
async def confirm_kkiapay_checkout(
    token: str,
    payload: ConfirmKKiaPayRequest,
    request: Request,
    container: RuntimeContainer = Depends(get_container),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """@brief Confirme un paiement KKiaPay côté serveur via `/api/v1/transactions/status`.

    Vérifie le jeton `ps_ck_`, le rate-limit IP, le statut `SUCCESS`, la devise et la
    concordance exacte du montant avant toute transition sous verrou `FOR UPDATE`.

    @param token Jeton checkout HMAC-SHA256 préfixé `ps_ck_`.
    @param payload Corps JSON contenant `transaction_id` retourné par le widget.
    @param request Requête HTTP courante (utilisée pour le rate-limiting IP).
    @param container Conteneur applicatif injecté.
    @param db Session SQLAlchemy asynchrone.
    @return Dictionnaire de confirmation contenant `status` et `redirect_url`.
    @throws HTTPException 400/404/409/422/429/502 selon la vérification effectuée.
    """
    client_host = request.client.host if request.client else "unknown"
    ip_hash = hash_ip_address(client_host, container.settings.ip_hash_salt)
    allowed, retry_after = await container.rate_limiter.allow(
        f"checkout_confirm:{ip_hash}",
        limit=container.settings.rate_limit_requests_per_minute,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
            detail={"code": "RATE_LIMITED", "message": "Trop de tentatives de confirmation."},
        )

    claims = _decode_claims_or_404(token, container)
    try:
        safe_tx_id = validate_provider_reference(payload.transaction_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_REQUEST", "message": "Identifiant de transaction invalide."},
        ) from exc

    pay_stmt = (
        select(Payment)
        .where(
            Payment.tenant_id == claims.tenant_id,
            Payment.provider == "kkiapay",
            Payment.provider_reference == claims.partner_ref,
        )
        .with_for_update()
    )
    payment = (await db.execute(pay_stmt)).scalar_one_or_none()
    if payment is None:
        idempotent_stmt = (
            select(Payment)
            .where(
                Payment.tenant_id == claims.tenant_id,
                Payment.provider == "kkiapay",
                Payment.provider_reference == safe_tx_id,
            )
            .with_for_update()
        )
        candidate = (await db.execute(idempotent_stmt)).scalar_one_or_none()
        if candidate is not None:
            meta = candidate.metadata_json if isinstance(candidate.metadata_json, dict) else {}
            if meta.get("_psp_partner_ref") == claims.partner_ref:
                payment = candidate
            else:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={
                        "code": "TRANSACTION_ALREADY_USED",
                        "message": "Cet identifiant de transaction KKiaPay a déjà été consommé.",
                    },
                )

    if payment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Paiement introuvable."},
        )

    if payment.status == "SUCCEEDED":
        return {
            "status": "SUCCEEDED",
            "payment_id": str(payment.id),
            "provider_reference": payment.provider_reference,
            "redirect_url": claims.return_url,
        }
    if payment.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "INVALID_STATE", "message": "Le paiement n'est plus en attente."},
        )

    # Anti-rejeu strict : aucun autre paiement KKiaPay du tenant ne peut déjà consommer safe_tx_id.
    replay_stmt = (
        select(Payment)
        .where(
            Payment.tenant_id == claims.tenant_id,
            Payment.provider == "kkiapay",
            Payment.provider_reference == safe_tx_id,
            Payment.id != payment.id,
        )
        .with_for_update()
    )
    if (await db.execute(replay_stmt)).scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "TRANSACTION_ALREADY_USED",
                "message": "Cet identifiant de transaction KKiaPay a déjà été consommé.",
            },
        )

    cfg_stmt = select(ProviderConfig).where(
        ProviderConfig.tenant_id == claims.tenant_id,
        ProviderConfig.provider == "kkiapay",
        ProviderConfig.mode == payment.mode,
        ProviderConfig.is_active.is_(True),
    )
    cfg = (await db.execute(cfg_stmt)).scalar_one_or_none()
    if cfg is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "NO_PROVIDER_AVAILABLE", "message": "Configuration KKiaPay absente."},
        )

    try:
        creds = container.cipher.decrypt(
            cfg.encrypted_credentials,
            key_version=cfg.key_version,
            tenant_id=claims.tenant_id,
            provider="kkiapay",
        )
    except CryptoDecryptionError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"code": "CONFIGURATION_ERROR", "message": "Configuration prestataire illisible."},
        ) from exc
    public_key = creds.get("public_key", "").strip()
    private_key = creds.get("private_key", "").strip()
    secret_key = creds.get("secret_key", "").strip()
    if not public_key or not private_key or not secret_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"code": "CONFIGURATION_ERROR", "message": "Clés serveur KKiaPay incomplètes."},
        )

    normalized_mode = normalize_connector_mode(payment.mode)
    base_url = _KKIAPAY_SANDBOX_API if normalized_mode == "sandbox" else _KKIAPAY_LIVE_API
    try:
        response = await send_http_request(
            container.http_client,
            DEFAULT_TIMEOUT_SECONDS,
            "POST",
            f"{base_url}/api/v1/transactions/status",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "x-api-key": public_key,
                "x-private-key": private_key,
                "x-secret-key": secret_key,
            },
            json_body={"transactionId": safe_tx_id},
        )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "UPSTREAM_PROVIDER_ERROR", "message": "Erreur réseau KKiaPay."},
        ) from exc

    if response.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "UPSTREAM_PROVIDER_ERROR", "message": "Vérification KKiaPay refusée."},
        )

    data = decode_json_object(response)
    if data is None:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "UPSTREAM_PROVIDER_ERROR", "message": "Réponse KKiaPay invalide."},
        )

    remote_status = str(data.get("status", "")).strip().upper()
    if remote_status not in _KKIAPAY_SUCCESS_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "PAYMENT_NOT_CONFIRMED", "message": "Transaction non confirmée côté PSP."},
        )

    # Contrôle strict côté serveur du montant et de la devise contre toute manipulation client.
    remote_amount = data.get("amount")
    if isinstance(remote_amount, bool) or not isinstance(remote_amount, int) or remote_amount != payment.amount:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "AMOUNT_MISMATCH", "message": "Montant confirmé non concordant."},
        )

    remote_currency = data.get("currency")
    if remote_currency is not None and str(remote_currency).strip().upper() != payment.currency:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "CURRENCY_MISMATCH", "message": "Devise confirmée non concordante."},
        )

    remote_partner: object = data.get("partnerId") or data.get("stateData")
    if isinstance(remote_partner, dict):
        remote_partner = remote_partner.get("partnerId") or remote_partner.get("data")
    if not isinstance(remote_partner, str) or not remote_partner.strip() or not hmac.compare_digest(
        remote_partner.strip().encode("utf-8"),
        claims.partner_ref.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "REFERENCE_MISMATCH", "message": "Référence partenaire non concordante."},
        )

    try:
        provider_fee = parse_optional_int(data.get("fees"), "fees")
    except ValueError:
        provider_fee = None
    net_amount = (payment.amount - provider_fee) if provider_fee is not None else None

    updated_meta = dict(payment.metadata_json) if isinstance(payment.metadata_json, dict) else {}
    updated_meta.setdefault("_psp_partner_ref", claims.partner_ref)
    payment.metadata_json = updated_meta
    payment.provider_reference = safe_tx_id
    updated, changed = await transition_payment_status(
        db,
        tenant_id=claims.tenant_id,
        payment_id=payment.id,
        target_status="SUCCEEDED",
        provider_fee=provider_fee,
        net_amount=net_amount,
    )
    if changed and updated is not None:
        db.add(
            WebhookDelivery(
                tenant_id=claims.tenant_id,
                payment_id=updated.id,
                event_type="payment.succeeded",
                payload={
                    "payment_id": str(updated.id),
                    "status": updated.status,
                    "amount": updated.amount,
                    "currency": updated.currency,
                    "provider": updated.provider,
                    "provider_reference": updated.provider_reference,
                },
            )
        )
    await db.commit()
    return {
        "status": "SUCCEEDED",
        "payment_id": str(payment.id),
        "provider_reference": safe_tx_id,
        "redirect_url": claims.return_url,
    }
