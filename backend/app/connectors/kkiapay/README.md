# Connecteur KKiaPay (`kkiapay`)

Connecteur Open Source PaySwitch pour **KKiaPay** (UEMOA : `XOF`, Mobile Money & Cartes) avec mini-page Checkout hébergée signée.

## Identifiants requis (`credentials_schema`)
- `public_key` : clé publique widget (`secret: false`, seule clé exposée dans le Checkout HTML).
- `private_key` : clé privée serveur (`secret: true`, jamais exposée côté navigateur).
- `secret_key` : clé secrète serveur (`secret: true`, jamais exposée côté navigateur).
- `webhook_secret` : secret webhook comparé en temps constant à `x-kkiapay-secret` (`secret: true`).

## Particularités protocolaires
- `create_payment` génère une référence interne `kk_...` et une URL signée `/v1/checkout/kkiapay/ps_ck_...`.
- `verify_and_parse_webhook` compare `x-kkiapay-secret` en temps constant, renseigne `merchant_reference` (`partnerId`/`stateData`), et s'appuie sur `requires_webhook_verification: true` pour confirmer le statut via `POST /api/v1/transactions/status`.
- `refund_payment` déclenche un remboursement total via `POST /api/v1/transactions/revert` (tout montant partiel éventuel est ignoré par l'API KKiaPay v1).

## Validation locale

```bash
cd backend && uv run pytest app/connectors/kkiapay/tests/test_contract.py -v
```
