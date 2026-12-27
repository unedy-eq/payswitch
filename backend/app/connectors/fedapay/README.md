# Connecteur FedaPay (`fedapay`)

Connecteur Open Source PaySwitch pour l'API REST **FedaPay v1** (UEMOA : `XOF`, Mobile Money & Cartes).

## Identifiants requis (`credentials_schema`)
- `secret_key` : clé secrète FedaPay (`sk_sandbox_...` ou `sk_live_...`).
- `webhook_secret` : secret de signature webhook (`whsec_...`).

## Particularités protocolaires
- Normalisation automatique de `mode`: `"test"` / `"sandbox"` vers `https://sandbox-api.fedapay.com/v1`, `"live"` vers `https://api.fedapay.com/v1`.
- Création de paiement en 2 appels séquentiels (`POST /v1/transactions` puis `POST /v1/transactions/{id}/token`).
- Signature webhook `X-FEDAPAY-SIGNATURE` (`t=<unix>,s=<hmac_sha256>`) vérifiée en temps constant sur `f"{t}." + raw_body` avec fenêtre anti-replay de 300 secondes.
- Remboursement programmatique absent de l'API REST v1 (`supports_refund: false`, `refund_payment` retourne `False`).

## Validation locale

```bash
cd backend && uv run pytest app/connectors/fedapay/tests/test_contract.py -v
```
