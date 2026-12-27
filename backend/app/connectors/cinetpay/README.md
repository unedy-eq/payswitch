# Connecteur CinetPay v2 (`cinetpay`)

Connecteur Open Source PaySwitch pour l'API **CinetPay Checkout v2** (UEMOA, CEMAC, RDC, Guinée).

## Identifiants requis (`credentials_schema`)
- `apikey` : clé API marchande CinetPay (`secret: true`).
- `site_id` : identifiant numérique du site marchand (`secret: false`).
- `secret_key` : clé secrète HMAC-SHA256 utilisée pour valider `x-token` (`secret: true`).

## Particularités protocolaires
- Validation stricte avant appel réseau : en `XOF` et `XAF`, le montant doit être entier `>= 100` et multiple de `5`.
- Vérification IPN zero-trust : `x-token` (HMAC-SHA256 sur les 16 champs canoniques `cpm_*`) + concordance `cpm_site_id`, puis `new_status="PENDING"` avec `requires_webhook_verification: true` imposant `POST /v2/payment/check` côté serveur.
- Remboursement programmatique non exposé sur Checkout v2 (`supports_refund: false`).

## Validation locale

```bash
cd backend && uv run pytest app/connectors/cinetpay/tests/test_contract.py -v
```
