# 04 — Catalogue Technique des PSP Africains & Diaspora (`PaySwitch` Panafricain)

> **Audit des 30 prestataires et agrégateurs à documentation publique ouverte** couvrant les **5 régions d'Afrique (54 pays cibles) + Diaspora/International**.
> **Décision V1 :** les **16 prestataires qui exposent une API Solde temps réel (`get_balance`)** forment le périmètre **V1** ; les **14 autres** forment le périmètre **V2** (implémentés progressivement après la V1).

---

## 1. Vue d'Ensemble & Stratégie Open-Core (2 Dépôts Strictement Séparés)

- **Dépôt 1 Open Source (`payswitch`, `Apache-2.0`) :** cœur d'orchestration autonome, 16 connecteurs V1 en mode *Plugin-per-Folder* (Payin, Status, Refund, Webhooks), routage multi-critères, Circuit Breaker zéro-pause, Transactional Outbox et Dashboard OSS basique (clés BYOK, règles pays, transactions, replay webhooks).
- **Dépôt 2 Privé (`payswitch-cloud`, Non Open Source, Licence `unedy•`) :** consomme `payswitch` comme socle et héberge exclusivement les modules commerciaux : **Cockpit Trésorerie & Soldes respectifs par PSP** (solde total reçu par devise, solde temps réel de chaque PSP, volume transité, `%` transactions & `%` montants par PSP, taux de succès), **Initiation de Retraits (Payouts 2FA)**, Smart Routing par coût, Checkout 3G, Alertes WhatsApp/Slack, KMS managé et Multi-org Cloud.

---

## 2. Tableau Maître des 30 Prestataires à Documentation Ouverte (16 V1 + 14 V2)

| # | Prestataire | Région / Couverture | Devises clés | Sandbox | API Solde (`get_balance`) | Refund API | Signature Webhook | Vague |
|---|---|---|---|---|---|---|---|---|
| 1 | **Flutterwave** | Panafricain (30+ pays) | `NGN, GHS, KES, UGX, TZS, ZAR, XOF, XAF, EGP, USD, EUR` | ✅ Oui | ✅ `GET /v3/balances` | ✅ Oui | Header `verif-hash` | **V1 (1/16)** |
| 2 | **Paystack** | NG, GH, KE, ZA, CI | `NGN, GHS, KES, ZAR, XOF, USD` | ✅ Oui | ✅ `GET /balance` | ✅ Oui | `x-paystack-signature` (HMAC-SHA512) | **V1 (2/16)** |
| 3 | **PawaPay** | Panafricain Mobile Money (17+ pays) | `XOF, XAF, KES, UGX, TZS, RWF, ZMW, GHS, CDF...` | ✅ Oui | ✅ `GET /v1/balances` | ✅ Oui | RFC-9421 (`Signature` + `Content-Digest`) | **V1 (3/16)** |
| 4 | **FedaPay** | UEMOA (BJ, TG, CI, SN, BF, ML, NE, GW) | `XOF` | ✅ Oui | ✅ `GET /v1/balances` | ❌ Non (dashboard uniquement) | `X-FEDAPAY-SIGNATURE` (HMAC-SHA256, `t=...,s=...`) | **V1 (4/16)** |
| 5 | **Wave Business** | SN, CI, ML, BF, UG, GM | `XOF, UGX, GMD` | ❌ Prod only | ✅ `GET /v1/balance` | ✅ Oui | `Wave-Signature` (`t=...,v1=...` HMAC-SHA256) | **V1 (5/16)** |
| 6 | **PayDunya** | UEMOA (SN, CI, BJ, TG, BF, ML) | `XOF` | ✅ Oui | ✅ API Solde compte | ⚠️ Partiel | `data[hash]` = `SHA-512(master_key)` | **V1 (6/16)** |
| 7 | **Monnify** | Nigeria (NG) | `NGN` | ✅ Oui | ✅ `GET /api/v2/disbursements/wallet-balance` | ✅ Oui | `monnify-signature` (HMAC-SHA512, live only) | **V1 (7/16)** |
| 8 | **Hubtel** | Ghana (GH) | `GHS` | ✅ Oui | ✅ Wallet API | ✅ Oui | `X-Verify` (HMAC-SHA256 Base64) | **V1 (8/16)** |
| 9 | **NotchPay** | Cameroun / CEMAC (CM, GA, CG...) | `XAF, XOF, EUR, USD` | ✅ Oui | ✅ `GET /balance` | ✅ Oui | `x-notch-signature` (HMAC-SHA256) | **V1 (9/16)** |
| 10 | **CamPay** | Cameroun (CM) | `XAF` | ✅ Oui | ✅ `POST /api/balance/` (split MTN/Orange) | ❌ Non | Webhook Key + vérif `/api/transaction/{ref}/` | **V1 (10/16)** |
| 11 | **M-Pesa Daraja** | Kenya, Tanzanie (KE, TZ) | `KES, TZS` | ✅ Oui | ✅ Async `accountbalance/v1/query` | ✅ Reversal API | Callback HTTPS + vérif STK Query | **V1 (11/16)** |
| 12 | **Chapa** | Éthiopie (ET) | `ETB, USD` | ✅ Oui | ✅ `GET /v1/balances` | ⚠️ Partiel | `x-chapa-signature` (HMAC-SHA256) | **V1 (12/16)** |
| 13 | **Chargily Pay v2** | Algérie (DZ — CIB / Edahabia) | `DZD` | ✅ Oui | ✅ `GET /balance` | ❌ Non | Header `signature` (HMAC-SHA256) | **V1 (13/16)** |
| 14 | **Konnect** | Tunisie (TN — Flouci / e-DINAR / Cartes) | `TND, EUR, USD` | ✅ Oui | ✅ Wallet API | ⚠️ Partiel | Webhook + vérif `GET /payments/:id` | **V1 (14/16)** |
| 15 | **MTN MoMo Open API** | Opérateur Direct (15+ pays Afrique) | `XOF, XAF, UGX, GHS, ZMW, RWF, NGN...` | ✅ Oui | ✅ `GET /collection/v1_0/account/balance` | ❌ Non | Callback unique (zéro retry → **polling obligatoire**) | **V1 (15/16)** |
| 16 | **Stripe** | International / Diaspora | `EUR, USD, GBP, CAD, CHF, XOF...` | ✅ Oui | ✅ `GET /v1/balance` | ✅ Oui | `Stripe-Signature` (HMAC-SHA256 + `t=`) | **V1 (16/16)** |
| 17 | **CinetPay** | UEMOA + CEMAC + RDC + GN | `XOF, XAF, CDF, GNF, USD` | ✅ Oui | ⚠️ Payout API uniquement | ❌ Non (dashboard uniquement) | `x-token` (HMAC-SHA256 16 champs) + vérif `/v2/payment/check` | **V2** |
| 18 | **KKiaPay** | UEMOA (BJ, TG, CI, SN) | `XOF` | ✅ Oui | ❌ Dashboard uniquement | ✅ Oui | `x-kkiapay-secret` + vérif API | **V2** |
| 19 | **Paymob** | Afrique du Nord / MENA (EG, UAE, SA...) | `EGP, USD, EUR` | ✅ Oui | ❌ Dashboard uniquement | ✅ Oui | Query `?hmac=` (HMAC-SHA512 champs ordonnés) | **V2** |
| 20 | **YouCan Pay** | Maroc (MA — CMI / Cartes / CashPlus) | `MAD, EUR, USD` | ✅ Oui | ❌ Dashboard uniquement | ✅ Oui | `X-YOUCANPAY-SIGNATURE` (HMAC-SHA256) | **V2** |
| 21 | **FeexPay** | BJ, TG, CI, SN, BF, CG | `XOF, XAF` | ✅ Oui | ❌ Dashboard uniquement | ⚠️ Partiel | Callback + vérif API statut | **V2** |
| 22 | **Pesapal v3** | Afrique de l'Est (KE, UG, TZ, RW, MW, ZM, ZW) | `KES, UGX, TZS, RWF, ZMW, USD` | ✅ Oui | ❌ Dashboard uniquement | ✅ Oui | IPN trigger + vérif `GetTransactionStatus` | **V2** |
| 23 | **AzamPay** | Tanzanie (TZ) | `TZS` | ✅ Oui | ❌ Dashboard uniquement | ❌ Non | Callback Password + `transactionStatus` | **V2** |
| 24 | **DPO Pay** | Panafricain (20+ pays Est/Sud/Ouest) | `KES, ZAR, GHS, ZMW, TZS, UGX, USD, EUR` | ✅ Oui | ❌ Dashboard uniquement | ✅ `refundToken` | XML `verifyToken` obligatoire | **V2** |
| 25 | **Yoco** | Afrique du Sud (ZA) | `ZAR` | ✅ Oui | ❌ Dashboard uniquement | ✅ Oui | Standard Webhooks `webhook-signature` (HMAC-SHA256) | **V2** |
| 26 | **PayFast** | Afrique du Sud (ZA) | `ZAR` | ✅ Oui | ❌ Dashboard uniquement | ✅ API | Signature MD5 + boucle validation ITN | **V2** |
| 27 | **Ozow** | Afrique du Sud (ZA — Instant EFT) | `ZAR` | ✅ Oui | ❌ Dashboard uniquement | ✅ Oui | Hash SHA-512 sur champs postback | **V2** |
| 28 | **Paynow** | Zimbabwe (ZW — EcoCash/OneMoney) | `USD, ZWG` | ✅ Oui | ❌ Dashboard uniquement | ❌ Non | Hash SHA-512 + `poll_url` obligatoire | **V2** |
| 29 | **Airtel Money Open API** | Opérateur Direct (14 pays Afrique) | `KES, UGX, TZS, RWF, ZMW, XAF, XOF, NGN...` | ✅ Oui | ⚠️ Selon OpCo / header payout | ✅ Refund API | `X-Signature` (HMAC-SHA256) + IP Whitelist | **V2** |
| 30 | **PayPal** | International / Diaspora | `EUR, USD, GBP, CAD...` | ✅ Oui | ✅ `GET /v1/reporting/balances` | ✅ Captures Refund | API `/v1/notifications/verify-webhook-signature` | **V2** |

*(Total : **30 connecteurs** documentés — couvrant les 5 régions africaines et la diaspora.)*

---

## 3. Fiches Techniques Détaillées par Région

### 3.1 Super-Agrégateurs Panafricains

#### 1. Flutterwave (v3)
- **Base URL :** `https://api.flutterwave.com/v3` (Test & Live distingués par le préfixe de clé `FLWSECK_TEST-` / `FLWSECK-`)
- **Auth :** `Authorization: Bearer <SECRET_KEY>`
- **Create Payment :** `POST /v3/payments` (Standard Checkout → retourne `data.link`)
- **Get Status :** `GET /v3/transactions/{id}/verify` ou `GET /v3/transactions?tx_ref={ref}`
- **Refund :** `POST /v3/transactions/{id}/refund` (`amount` optionnel pour partiel)
- **Get Balance :** ✅ `GET /v3/balances` (retourne `available_balance` et `ledger_balance` par devise)
- **Webhook :** Header `verif-hash` comparé en temps constant (`hmac.compare_digest`) au `secret_hash` configuré + double vérification `/verify`.

#### 2. Paystack
- **Base URL :** `https://api.paystack.co` (`sk_test_...` / `sk_live_...`)
- **Auth :** `Authorization: Bearer <SECRET_KEY>`
- **Create Payment :** `POST /transaction/initialize` → `data.authorization_url`
- **Get Status :** `GET /transaction/verify/{reference}`
- **Refund :** `POST /refund` (`transaction`, `amount` optionnel)
- **Get Balance :** ✅ `GET /balance` (array `[{ currency, balance }]` en sous-unités)
- **Webhook :** Header `x-paystack-signature` = `HMAC-SHA512(raw_body, SECRET_KEY)` en hex.

#### 3. PawaPay (Spécialiste Mobile Money Panafricain — 17+ pays)
- **Base URL :** Sandbox `https://api.sandbox.pawapay.io` · Live `https://api.pawapay.io`
- **Auth :** `Authorization: Bearer <API_TOKEN>` (+ signature sortante optionnelle RFC-9421)
- **Create Payment (Deposit) :** `POST /v1/deposits` (`depositId` UUID, `amount`, `currency`, `correspondent` ex. `MTN_MOMO_BEN`, `payer.MSISDN`) — déclenche un push USSD direct sur le téléphone.
- **Get Status :** `GET /v1/deposits/{depositId}` (`ACCEPTED`, `SUBMITTED`, `COMPLETED`, `FAILED`)
- **Refund :** `POST /v1/refunds`
- **Get Balance :** ✅ `GET /v1/balances` (float disponible par devise/pays)
- **Webhook :** HTTP Message Signatures **RFC-9421** (`Signature`, `Signature-Input`, `Content-Digest`) vérifiées via clé publique PawaPay.

#### 4. DPO Pay (Network International — 20+ pays)
- **Base URL :** `https://secure.3gdirectpay.com/API/v6/` (ou `v7/`)
- **Protocole :** **XML sur HTTP POST** (`Content-Type: application/xml`)
- **Auth :** `<CompanyToken>` dans le corps XML
- **Create Payment :** `<Request>createToken</Request>` → `TransToken` → redirection `https://secure.3gdirectpay.com/payv2.php?ID={TransToken}`
- **Get Status :** `<Request>verifyToken</Request>` (`Result == "000"` = succès)
- **Refund :** `<Request>refundToken</Request>`
- **Get Balance :** ❌ Non exposé (tableau de bord uniquement).

---

### 3.2 Afrique de l'Ouest — UEMOA (Francophone)

#### 5. FedaPay
- **Base URL :** Sandbox `https://sandbox-api.fedapay.com/v1` · Live `https://api.fedapay.com/v1`
- **Auth :** `Authorization: Bearer <SECRET_KEY>`
- **Create Payment :** `POST /v1/transactions` puis `POST /v1/transactions/{id}/token` → `url`
- **Get Status :** `GET /v1/transactions/{id}`
- **Refund :** ❌ Non exposé sur l'API REST publique v1 (gestion depuis le dashboard marchand uniquement).
- **Get Balance :** ✅ `GET /v1/balances`
- **Webhook :** Header `X-FEDAPAY-SIGNATURE` (`t=...,s=...`, HMAC-SHA256 sur `f"{t}." + raw_body`, tolérance anti-replay 300s).

#### 6. CinetPay (v2)
- **Base URL :** `https://api-checkout.cinetpay.com/v2`
- **Auth :** `apikey` + `site_id` dans le JSON body
- **Create Payment :** `POST /v2/payment` → `data.payment_url` (montants `XOF`/`XAF` >= 100 et multiples de 5)
- **Get Status :** `POST /v2/payment/check` (`code == "00"` & `status == "ACCEPTED"`)
- **Refund :** ❌ Non exposé sur l'API Checkout v2 (gestion depuis le dashboard marchand uniquement).
- **Get Balance :** ⚠️ Uniquement via l'API Transfert/Payout (auth séparée), pas sur l'API Checkout standard.
- **Webhook :** Header `x-token` (HMAC-SHA256 sur la concaténation des 16 champs canoniques `cpm_*` et vérification `cpm_site_id`) + **règle stricte :** toujours appeler `/v2/payment/check` côté serveur à réception du webhook (`requires_webhook_verification: true`).

#### 7. KKiaPay
- **Base URL :** Sandbox `https://api-sandbox.kkiapay.me` · Live `https://api.kkiapay.me`
- **Auth :** Headers `x-api-key`, `x-private-key`, `x-secret-key`
- **Create Payment :** Widget JS/Token (redirection via Checkout hébergé PaySwitch)
- **Get Status :** `POST /api/v1/transactions/status` (`transactionId`)
- **Refund :** `POST /api/v1/transactions/revert`
- **Get Balance :** ❌ Non exposé par API (Operation vs Availability Balance visibles sur le dashboard).
- **Webhook :** Header `x-kkiapay-secret` comparé en temps constant au hash secret configuré + vérification statut API.

#### 8. Wave Business (SN, CI, ML, BF, UG, GM)
- **Base URL :** `https://api.wave.com` (**⚠️ Pas d'environnement Sandbox — clés liées à un pays précis**, ex. `wave_sn_prod_...` ≠ `wave_ci_prod_...`).
- **Auth :** `Authorization: Bearer <API_KEY>`
- **Create Payment :** `POST /v1/checkout/sessions` → `wave_launch_url`
- **Get Status :** `GET /v1/checkout/sessions/{id}`
- **Refund :** `POST /v1/checkout/sessions/{id}/refund`
- **Get Balance :** ✅ `GET /v1/balance`
- **Webhook :** Header `Wave-Signature: t=<timestamp>,v1=<hex_hmac_sha256>`.

#### 9. PayDunya
- **Base URL :** `https://app.paydunya.com/api/v1` (et `/sandbox-api/v1`)
- **Auth :** Headers `PAYDUNYA-MASTER-KEY`, `PAYDUNYA-PRIVATE-KEY`, `PAYDUNYA-TOKEN`
- **Create Payment :** `POST /checkout-invoice/create` → `response_text` (URL facture)
- **Get Status :** `GET /checkout-invoice/confirm/{token}`
- **Get Balance :** ✅ Endpoint solde compte marchand
- **Webhook :** `application/x-www-form-urlencoded` → vérifier `hmac.compare_digest(sha512(master_key), data['hash'])` + double check `/confirm/{token}`.

#### 10. FeexPay
- **Base URL :** `https://api-v2.feexpay.me`
- **Auth :** `Authorization: Bearer <API_KEY>` + `shop_id`
- **Create Payment :** `POST /api/transactions/requesttopay/integration`
- **Get Status :** Endpoint statut par référence
- **Get Balance :** ❌ Non exposé.

---

### 3.3 Afrique de l'Ouest — Anglophone (NG, GH)

#### 11. Monnify (Nigeria)
- **Base URL :** Sandbox `https://sandbox.monnify.com` · Live `https://api.monnify.com`
- **Auth :** `POST /api/v1/auth/login` (Basic Auth `apiKey:clientSecret`) → JWT Bearer Token
- **Create Payment :** `POST /api/v1/merchant/transactions/init-transaction`
- **Get Status :** `GET /api/v2/transactions/{encodedTransactionReference}`
- **Get Balance :** ✅ `GET /api/v2/disbursements/wallet-balance`
- **Webhook :** Header `monnify-signature` = `HMAC-SHA512(raw_body, clientSecret)` (⚠️ absent en sandbox, actif en live).

#### 12. Hubtel (Ghana)
- **Base URL :** `https://payproxyapi.hubtel.com` (et `https://rmsc.hubtel.com`)
- **Auth :** HTTP Basic Auth (`ClientId:ClientSecret`)
- **Create Payment :** `POST /items/initiate` → `checkoutUrl`
- **Get Status :** Endpoint status par `clientReference`
- **Get Balance :** ✅ Wallet balance API
- **Webhook :** Header `X-Verify` = `Base64(HMAC-SHA256(raw_body, secret))`.

---

### 3.4 Afrique Centrale — CEMAC & RDC

#### 13. NotchPay (Cameroun / CEMAC)
- **Base URL :** `https://api.notchpay.co`
- **Auth :** `Authorization: <PUBLIC_KEY>` (et Private Key pour opérations admin/solde)
- **Create Payment :** `POST /payments/initialize` → `authorization_url`
- **Get Status :** `GET /payments/{reference}` (`status == "complete"`)
- **Get Balance :** ✅ `GET /balance`
- **Webhook :** Header `x-notch-signature` = `HMAC-SHA256(raw_body, hash_key)`.

#### 14. CamPay (Cameroun)
- **Base URL :** Demo `https://demo.campay.net` · Live `https://www.campay.net`
- **Auth :** `Authorization: Token <PERMANENT_OR_TEMP_TOKEN>` (`POST /api/token/`)
- **Create Payment :** `POST /api/collect/` (montant entier, numéro avec préfixe `237`)
- **Get Status :** `GET /api/transaction/{reference}/`
- **Get Balance :** ✅ `POST /api/balance/` → retourne `total_balance`, `mtn_balance`, `orange_balance` en `XAF`.
- **Webhook :** Validation par `Webhook Key` + double check statut API.

---

### 3.5 Afrique de l'Est

#### 15. M-Pesa Daraja (Safaricom — Kenya / Tanzanie)
- **Base URL :** Sandbox `https://sandbox.safaricom.co.ke` · Live `https://api.safaricom.co.ke`
- **Auth :** OAuth2 `GET /oauth/v1/generate?grant_type=client_credentials` (Basic Auth `ConsumerKey:ConsumerSecret`)
- **Create Payment (STK Push) :** `POST /mpesa/stkpush/v1/processrequest` (prompt PIN direct)
- **Get Status :** `POST /mpesa/stkpushquery/v1/query` (`ResultCode == 0`)
- **Get Balance :** ✅ **Asynchrone** via `POST /mpesa/accountbalance/v1/query` (le solde est poussé sur `ResultURL`, format `Working Account|KES|46713.00&...` → PaySwitch met en cache le dernier résultat reçu en DB/Redis).
- **Webhook :** Callback JSON sur `CallBackURL` (HTTPS SSL valide obligatoire).

#### 16. Pesapal (v3 — KE, UG, TZ, RW, MW, ZM, ZW)
- **Base URL :** Sandbox `https://cybqa.pesapal.com/pesapalv3` · Live `https://pay.pesapal.com/v3`
- **Auth :** `POST /api/Auth/RequestToken` → JWT Bearer (valide 5 min → cache Redis 4 min)
- **Setup IPN :** `POST /api/URLSetup/RegisterIPN` → `ipn_id` obligatoire
- **Create Payment :** `POST /api/Transactions/SubmitOrderRequest` → `redirect_url`
- **Get Status :** `GET /api/Transactions/GetTransactionStatus?orderTrackingId={id}` (`status_code == 1` = COMPLETED)
- **Refund :** `POST /api/Transactions/RefundRequest`
- **Get Balance :** ❌ Non exposé.

#### 17. Chapa (Éthiopie — ETB)
- **Base URL :** `https://api.chapa.co/v1`
- **Auth :** `Authorization: Bearer <SECRET_KEY>`
- **Create Payment :** `POST /v1/transaction/initialize` → `checkout_url`
- **Get Status :** `GET /v1/transaction/verify/{tx_ref}`
- **Get Balance :** ✅ `GET /v1/balances`
- **Webhook :** Header `x-chapa-signature` = `HMAC-SHA256(raw_body, webhook_secret)` + vérif `/verify/{tx_ref}`.

#### 18. AzamPay (Tanzanie — TZS)
- **Base URL :** Sandbox & Live (`authenticator` + `checkout` endpoints)
- **Auth :** OAuth2 JWT + header `X-API-KEY`
- **Create Payment :** `POST /azampay/mno/checkout` (providers : `Airtel`, `Tigo`, `Halopesa`, `Azampesa`, `Mpesa`)
- **Get Status :** Endpoint `transactionStatus`
- **Get Balance :** ❌ Non exposé.

---

### 3.6 Afrique Australe

#### 19. Yoco (Afrique du Sud — ZAR)
- **Base URL :** `https://payments.yoco.com/api`
- **Auth :** `Authorization: Bearer <SECRET_KEY>`
- **Create Payment :** `POST /checkouts` → `redirectUrl`
- **Refund :** `POST /checkouts/{id}/refund`
- **Get Balance :** ❌ Non exposé.
- **Webhook :** Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature` en HMAC-SHA256).

#### 20. PayFast (Afrique du Sud — ZAR)
- **Base URL :** Sandbox `https://sandbox.payfast.co.za/eng/process` · Live `https://www.payfast.co.za/eng/process`
- **Signature :** MD5 sur paramètres triés alphabétiquement + `passphrase`
- **Webhook (ITN) :** Validation de signature MD5 + vérification IP + appel retour de confirmation vers PayFast.

#### 21. Ozow (Afrique du Sud — Instant EFT)
- **Auth :** `ApiKey` + `SiteCode` + `PrivateKey`
- **Signature :** Hash `SHA-512` sur concaténation ordonnée des champs + `PrivateKey`
- **Refund :** Supporté via API Ozow Payouts/Refunds.

#### 22. Paynow (Zimbabwe — EcoCash / OneMoney / Cartes)
- **Auth :** `Integration ID` + `Integration Key` (signature SHA-512)
- **Create Payment :** Web Checkout (redirect) ou Express Mobile (`ecocash`, `onemoney`) → retourne `poll_url`
- **Get Status :** Requête sur `poll_url` (indispensable en complément de `resultUrl`).

---

### 3.7 Afrique du Nord (Maghreb & Égypte)

#### 23. Paymob (Égypte / MENA — EGP)
- **Base URL :** `https://accept.paymob.com`
- **Auth :** `Authorization: Token <SECRET_KEY>` (Intention API moderne)
- **Create Payment :** `POST /v1/intention/` → `client_secret` + Unified Checkout URL
- **Refund :** `POST /api/acceptance/voids/refund` (`transaction_id`, `amount_cents`)
- **Get Balance :** ❌ Non exposé.
- **Webhook :** **Particularité critique :** signature passée en query param `?hmac=<hex>` calculée en `HMAC-SHA512` sur une **concaténation ordonnée de champs précis** du payload.

#### 24. Chargily Pay v2 (Algérie — CIB / Edahabia)
- **Base URL :** Test `https://pay.chargily.net/test/api/v2` · Live `https://pay.chargily.net/api/v2`
- **Auth :** `Authorization: Bearer <SECRET_KEY>` (`test_sk_...` / `live_sk_...`)
- **Create Payment :** `POST /checkouts` (`currency: "dzd"`) → `checkout_url`
- **Get Status :** `GET /checkouts/{id}`
- **Get Balance :** ✅ `GET /balance` (multi-devises `dzd`, `eur`, `usd`)
- **Webhook :** Header `signature` = `HMAC-SHA256(raw_body, SECRET_KEY)`.

#### 25. Konnect (Tunisie — TND, Flouci, e-DINAR, Cartes)
- **Base URL :** Sandbox `https://api.preprod.konnect.network/api/v2` · Live `https://api.konnect.network/api/v2`
- **Auth :** Header `x-api-key: <API_KEY>`
- **Create Payment :** `POST /payments/init-payment` (**⚠️ `amount` en millimes : `1 TND = 1000` !**) → `payUrl`
- **Get Status :** `GET /payments/{paymentId}` (`payment.status == "completed"`)
- **Get Balance :** ✅ Via Wallet API.

#### 26. YouCan Pay (Maroc — MAD, CMI, CashPlus)
- **Base URL :** `https://youcanpay.com/api` (Sandbox : `/sandbox/api`)
- **Auth :** `pri_key` (Tokenize) / Basic Auth `pri_key:` (API v2)
- **Create Payment :** `POST /api/tokenize` (`amount` en centimes, `currency: "MAD"`) → `token.id`
- **Webhook :** Header `X-YOUCANPAY-SIGNATURE` = `HMAC-SHA256(raw_body, private_key)`.

---

### 3.8 Opérateurs Télécoms Directs (Panafricains)

#### 27. MTN MoMo Open API (15+ pays)
- **Base URL :** Sandbox `https://sandbox.momodeveloper.mtn.com` · Live `https://momoapi.mtn.com`
- **Auth :** `Ocp-Apim-Subscription-Key` + OAuth2 Bearer Token (`1h` validité) + `X-Target-Environment` (`mtnbenin`, `mtnuganda`, `mtnghana`, etc.)
- **Create Payment :** `POST /collection/v1_0/requesttopay` (`X-Reference-Id: <UUIDv4>`) → `202 Accepted`
- **Get Status :** `GET /collection/v1_0/requesttopay/{reference_id}`
- **Get Balance :** ✅ `GET /collection/v1_0/account/balance`
- **⚠️ Piège critique :** MTN n'envoie le callback **qu'une seule fois sans retry**. Le worker ARQ PaySwitch doit planifier un **polling de sécurité** (ex. à +15s, +45s, +2min) pour toute transaction MTN restée en `PENDING`.

#### 28. Airtel Money Africa Open API (14 pays)
- **Base URL :** Sandbox `https://openapiuat.airtel.africa` · Live `https://openapi.airtel.africa`
- **Auth :** OAuth2 `POST /auth/oauth2/token` + headers pays (`X-Country`, `X-Currency`) + **IP Whitelisting obligatoire**
- **Create Payment :** `POST /merchant/v1/payments/` (USSD Push)
- **Get Status :** `GET /merchant/v1/payments/{transaction_id}` (`status_code == "TS"`)
- **Webhook :** `X-Signature` / `X-Auth-Signature` (HMAC-SHA256).

---

### 3.9 International & Diaspora

#### 29. Stripe
- **Base URL :** `https://api.stripe.com/v1`
- **Auth :** `Authorization: Bearer <sk_test_...|sk_live_...>`
- **Create Payment :** `POST /v1/checkout/sessions`
- **Get Status :** `GET /v1/checkout/sessions/{id}`
- **Refund :** `POST /v1/refunds`
- **Get Balance :** ✅ `GET /v1/balance` (`available` + `pending` par devise)
- **Webhook :** Header `Stripe-Signature` (`t=...,v1=...` HMAC-SHA256 + anti-replay 5 min).

#### 30. PayPal (REST v2)
- **Base URL :** Sandbox `https://api-m.sandbox.paypal.com` · Live `https://api-m.paypal.com`
- **Auth :** OAuth2 `client_credentials`
- **Create Payment :** `POST /v2/checkout/orders` → lien `approve`, puis `POST /v2/checkout/orders/{id}/capture`
- **Refund :** `POST /v2/payments/captures/{capture_id}/refund`
- **Get Balance :** ✅ `GET /v1/reporting/balances`
- **Webhook :** Vérification serveur via `POST /v1/notifications/verify-webhook-signature`.

---

## 4. Table de Précision Monétaire Africaine (Invariants `BIGINT`)

Tout montant dans PaySwitch est stocké en **entier `BIGINT`** (plus petite unité monétaire). Le moteur convertit automatiquement selon le tableau ISO 4217 ci-dessous :

| Décimales | Multiplicateur | Devises concernées | Exemple |
|---|---|---|---|
| **0 décimale** | `× 1` | `XOF`, `XAF`, `UGX`, `RWF`, `GNF`, `BIF`, `DJF`, `KMF`, `MGA` | `15000` = `15 000 XOF` |
| **2 décimales** | `× 100` | `NGN`, `GHS`, `KES`, `TZS`, `ZAR`, `ETB`, `EGP`, `MAD`, `DZD`, `CDF`, `ZMW`, `EUR`, `USD`, `GBP` | `2500` = `25,00 MAD` |
| **3 décimales** | `× 1000` | `TND` (Dinar tunisien — millimes), `LYD` (Dinar libyen) | `25000` = `25,000 TND` |

---

## 5. Spécification Pro (`payswitch-cloud` — Non Open Source) : Trésorerie, Soldes Respectifs, Analytics & Retraits

> **Rappel de périmètre :** Toute cette section est **exclue du dépôt Open Source `payswitch`** et implémentée uniquement dans le dépôt privé `payswitch-cloud` via les *Extension Ports* du cœur.

### 5.1 Ports de Capacité Pro (`BalanceReaderPort` & `PayoutExecutorPort`)
Dans `payswitch-cloud`, les connecteurs ayant déclaré `supports_balance: true` et/ou `supports_payout: true` dans leur `manifest.yaml` sont étendus côté serveur privé :

```python
class ProBalanceAndPayoutMixin(ABC):
    """@brief Contrat Pro (payswitch-cloud uniquement) : soldes respectifs et initiation de retraits."""

    @abstractmethod
    async def get_balance(self, credentials: dict[str, str], mode: str) -> list[ProviderBalance]:
        """@brief Retourne les soldes disponibles et en attente par devise sur le compte PSP."""

    @abstractmethod
    async def initiate_payout(
        self,
        credentials: dict[str, str],
        mode: str,
        *,
        amount: int,
        currency: str,
        destination_type: str,  # "mobile_money" | "bank_account"
        destination: dict[str, str],
        idempotency_key: str,
    ) -> dict[str, Any]:
        """@brief Déclenche un retrait depuis le solde PSP du marchand (2FA + AuditLog requis)."""
```

### 5.2 Endpoint Pro : `GET /v1/pro/treasury/overview`
Retourne en une seule requête (avec **cache Redis de 180 s** sur les appels `get_balance` + `?refresh_balances=true`) :
- **Solde total reçu par devise** (`totals_received_by_currency`)
- **Solde temps réel respectif sur chaque PSP** (`live_balances` avec `available`, `pending`, `breakdown` ex. MTN/Orange sur CamPay)
- **Volume transité**, **`%` des transactions** et **`%` des montants** par PSP
- **Taux de succès** (`success_rate_pct`) par PSP

### 5.3 Endpoint Pro : `POST /v1/pro/payouts` (Initiation de Retraits)
1. **Zéro mélange de devises :** les retraits respectent strictement la devise et le solde disponible du PSP ciblé.
2. **Sécurité Red-Team (`S-10`) :** exige une session Owner/Admin avec validation **2FA/TOTP**, un `Idempotency-Key` obligatoire, une vérification de plafond journalier, une liste blanche de comptes bénéficiaires/IP et une écriture immuable dans `audit_logs`.
3. **Résilience :** si l'API solde d'un PSP échoue ou timeout (`> 3 s`), le cockpit Pro affiche le dernier solde en cache avec un badge *« Non synchronisé »* sans jamais bloquer l'interface.
