# 02 — Contrats d'API Officiels & Spécification des Adapters PSP (`PaySwitch` V1)

> Source de vérité contractuelle entre le Backend Python (`FastAPI`), le Dashboard (`Next.js`), les SDKs (`JS/TS`, `Python`) et les **16 connecteurs V1** (tous dotés d'une API Solde `get_balance` — voir [04-catalogue-psp-afrique.md](04-catalogue-psp-afrique.md)).

---

## 1. Conventions Globales de l'API

- **Base URL :** `/v1`
- **Authentification API Client :** Header `Authorization: Bearer ps_live_<token>` ou `ps_test_<token>`
- **Idempotence obligatoire (mutations) :** Header `Idempotency-Key: <uuid-ou-cle-unique>` sur `POST /v1/payments` et `POST /v1/payments/{id}/refund`
- **Format :** `application/json; charset=utf-8`
- **Dates :** ISO 8601 UTC (`2026-12-11T10:30:00Z`)
- **Montants :** entier `integer` dans la plus petite unité de la devise (`15000` = `15 000 XOF` [0 déc.] ; `2500` = `25,00 EUR` [2 déc.] ; `25000` = `25,000 TND` [3 déc. / millimes])

### Format d'erreur standardisé
Toute erreur `4xx` / `5xx` retourne exactement cette enveloppe (zéro stacktrace, zéro fuite interne) :

```json
{
  "error": {
    "code": "NO_PROVIDER_AVAILABLE",
    "message": "Aucun prestataire actif ne couvre le couple pays BJ / devise XOF.",
    "request_id": "req_01JFK8X29M",
    "details": {
      "country": "BJ",
      "currency": "XOF"
    }
  }
}
```

| Code HTTP | Code interne | Signification |
|---|---|---|
| `400` | `INVALID_REQUEST` | Payload JSON malformé ou `Idempotency-Key` manquant |
| `401` | `UNAUTHORIZED` | Clé API absente, révoquée ou signature webhook invalide |
| `403` | `FORBIDDEN` | Accès refusé à une ressource d'un autre tenant |
| `404` | `NOT_FOUND` | Transaction ou prestataire introuvable |
| `409` | `IDEMPOTENCY_CONFLICT` | Même `Idempotency-Key` réutilisée avec un payload différent |
| `422` | `NO_PROVIDER_AVAILABLE` | Aucun PSP actif compatible pour `(country, currency)` |
| `429` | `RATE_LIMIT_EXCEEDED` | Quota de requêtes dépassé (header `Retry-After`) |
| `502` | `UPSTREAM_PROVIDER_ERROR` | Tous les PSP compatibles (y compris failover) ont échoué |

---

## 2. Endpoints API Publique (Consommés par les sites/apps clients)

### 2.1 `POST /v1/payments` — Créer un paiement unifié
**Headers :**
- `Authorization: Bearer ps_live_...`
- `Idempotency-Key: ord_2026_00491`

**Request Body :**
```json
{
  "amount": 15000,
  "currency": "XOF",
  "country": "BJ",
  "description": "Commande #491 — Boutique Cotonou",
  "return_url": "https://marchand.com/paiement/retour",
  "cancel_url": "https://marchand.com/paiement/annule",
  "customer": {
    "email": "client@exemple.com",
    "phone": "+2290197000000",
    "first_name": "Koffi",
    "last_name": "Mensah"
  },
  "preferred_provider": null,
  "metadata": {
    "order_id": "ORD-491"
  }
}
```

**Response `201 Created` :**
```json
{
  "id": "pay_01JFK9A12B",
  "status": "PENDING",
  "mode": "live",
  "amount": 15000,
  "currency": "XOF",
  "country": "BJ",
  "provider": "fedapay",
  "provider_reference": "feda_tx_883920",
  "checkout_url": "https://process.fedapay.com/eyJhbGciOi...",
  "failover_used": false,
  "metadata": {
    "order_id": "ORD-491"
  },
  "created_at": "2026-12-11T10:30:00Z"
}
```

### 2.2 `GET /v1/payments/{id}` — Consulter le statut d'un paiement
- Option query : `?sync=true` pour forcer une vérification temps réel auprès du PSP si la transaction est encore `PENDING`.
- **Response `200 OK` :** même schéma que `POST /v1/payments` + `updated_at`.

### 2.3 `POST /v1/payments/{id}/refund` — Rembourser un paiement (`SUCCEEDED` uniquement)
- **Headers :** `Idempotency-Key` obligatoire.
- **Request Body :** `{ "amount": 15000, "reason": "Annulation client" }` (`amount` optionnel → remboursement total par défaut).
- **Response `200 OK` :** `{ "id": "pay_01JFK9A12B", "status": "REFUNDED", "refunded_amount": 15000 }`.

---

## 3. Endpoints Administration (Dashboard Next.js)

Protégés par session `HttpOnly` (ou token admin interne) + RBAC strict sur le `tenant_id`.

| Méthode & Route | Description |
|---|---|
| `GET /v1/admin/providers/catalog` | Retourne la liste et le schéma `manifest.yaml` des connecteurs découverts (génération auto des formulaires UI) |
| `GET /v1/admin/providers` | Liste les prestataires configurés (retourne **uniquement** `masked_hint`, jamais les clés en clair) |
| `PUT /v1/admin/providers/{provider}` | Enregistre/met à jour les clés BYOK (`mode`, `credentials`, `priority`, `supported_countries`) → chiffrement `AES-256-GCM` + `AuditLog` |
| `POST /v1/admin/providers/{provider}/test` | Teste la connexion réelle vers l'API du PSP avant activation (`is_active = true` si OK) |
| `PATCH /v1/admin/routing/order` | Met à jour l'ordre de priorité par pays (`BJ: ["fedapay", "pawapay", "paydunya"]`) |
| `GET /v1/admin/api-keys` | Liste les clés API (`key_prefix`, `mode`, `last_used_at`) |
| `POST /v1/admin/api-keys` | Génère une nouvelle clé API (retournée **une seule fois** en clair) |
| `DELETE /v1/admin/api-keys/{id}` | Révoque immédiatement une clé API (`revoked_at = NOW()`) |
| `GET /v1/admin/payments` | Liste paginée & filtrable (`status`, `provider`, `country`, `mode`) |
| `POST /v1/admin/webhooks/{delivery_id}/replay` | Rejoue manuellement un webhook sortant en échec (`DEAD_LETTER`) |

### 3.1 Endpoints Propriétaires (`payswitch-cloud` — Non Open Source)

Montés exclusivement par le dépôt privé `payswitch-cloud` via les *Extension Ports* du cœur :

| Méthode & Route | Description (Cloud Pro uniquement) |
|---|---|
| `GET /v1/pro/treasury/overview` | **Cockpit Trésorerie & Analytics** : solde total reçu par devise, **soldes temps réel respectifs sur chaque PSP**, volume transité, **`%` transactions & `%` montants par PSP**, taux de succès |
| `POST /v1/pro/payouts` | **Initiation de retrait (Payout)** depuis le solde disponible d'un PSP vers un compte bancaire / Mobile Money vérifié (2FA + IP Whitelist + `Idempotency-Key` + `AuditLog`) |
| `GET /v1/pro/payouts/{id}` | Suivi et statut d'un retrait initié |

---

## 4. Contrat des Webhooks

### 4.1 Webhooks Entrants (PSP → PaySwitch)
- **Routes :**
  - `POST /v1/webhooks/inbound/{provider}/{tenant_id}` (standard BYOK par marchand)
  - `POST /v1/webhooks/inbound/{provider}` (fallback pour PSP n'acceptant qu'une seule URL webhook globale — résolution du tenant par `(provider, provider_reference)`)
- **Règles obligatoires :**
  1. Lecture du corps brut (`raw_body: bytes`) avant tout parsing JSON.
  2. Vérification de la signature spécifique du PSP via `hmac.compare_digest` (rejet `401` immédiat sinon).
  3. Verrou pessimiste `SELECT ... FOR UPDATE` sur `payments`.
  4. Mise à jour de la machine à états (transitions illégales ignorées).
  5. Enfilement du job ARQ pour notifier le marchand, puis retour `200 OK` au PSP.

### 4.2 Webhooks Sortants Normalisés (PaySwitch → Site Client)
Quel que soit le prestataire utilisé, le marchand reçoit **exactement ce format** :

**Headers envoyés :**
- `X-PaySwitch-Event: payment.succeeded`
- `X-PaySwitch-Timestamp: 1796985000`
- `X-PaySwitch-Signature: v1=<hex_hmac_sha256(timestamp + "." + raw_body, webhook_secret)>`

**Payload JSON :**
```json
{
  "event_id": "evt_01JFK9D45X",
  "type": "payment.succeeded",
  "created_at": "2026-12-11T10:31:12Z",
  "data": {
    "payment_id": "pay_01JFK9A12B",
    "status": "SUCCEEDED",
    "amount": 15000,
    "currency": "XOF",
    "country": "BJ",
    "provider": "fedapay",
    "provider_reference": "feda_tx_883920",
    "metadata": {
      "order_id": "ORD-491"
    }
  }
}
```

**Politique de Retry (Worker ARQ) :** 5 tentatives espacées (`10 s`, `1 min`, `5 min`, `30 min`, `2 h`) si code HTTP != `2xx` ou timeout `> 10 s`. Au bout de 5 échecs → statut `DEAD_LETTER` (rejouable depuis le dashboard).

---

## 5. Contrat Plugin-per-Folder (`manifest.yaml` & `BasePaymentProvider`)

Chaque connecteur réside dans un dossier autonome `backend/app/connectors/<slug>/` contenant :
- `manifest.yaml` : métadonnées déclaratives (pays, devises, méthodes, champs de clés BYOK requis pour l'UI, capacités `supports_balance`, `supports_payout`, `requires_polling_fallback`).
- `adapter.py` : implémentation pure Python (`httpx` async, zéro import FastAPI/SQLAlchemy/Redis).
- `README.md` : documentation technique de l'agrégateur (endpoints, webhooks, pièges).
- `tests/` : tests et fixtures validés par la suite de contrat commune.

Tout connecteur (les **16 dossiers V1** et futurs **14 dossiers V2**) **doit** implémenter ce contrat strict dans le cœur Open Source :

```python
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ProviderBalance:
    """@brief Structure normalisée de solde (utilisée via port d'extension Pro `payswitch-cloud`)."""
    currency: str
    available: int  # Plus petite unité monétaire (BIGINT)
    pending: int = 0
    breakdown: dict[str, int] | None = None  # Ex. CamPay: {"mtn": ..., "orange": ...}


@dataclass(frozen=True)
class ProviderPaymentResult:
    """@brief Résultat normalisé retourné après création d'un paiement chez un PSP."""
    provider_reference: str
    checkout_url: str | None  # None si flux USSD Push pur (ex. MTN MoMo, PawaPay, M-Pesa STK)
    status: str  # "PENDING" | "SUCCEEDED" | "FAILED"
    raw_meta: dict[str, Any]


@dataclass(frozen=True)
class NormalizedWebhookEvent:
    """@brief Événement webhook normalisé indépendant du prestataire."""
    provider_reference: str
    new_status: str  # "SUCCEEDED" | "FAILED" | "EXPIRED" | "REFUNDED"
    event_type: str  # "payment.succeeded" | "payment.failed" | ...
    raw_event_id: str | None


class BasePaymentProvider(ABC):
    """@brief Contrat abstrait unique du cœur Open Source pour tous les connecteurs PSP."""

    provider_name: str
    supported_countries: frozenset[str]
    supported_currencies: frozenset[str]
    supported_methods: frozenset[str]  # mobile_money, card, bank_transfer, ussd, qr
    requires_polling_fallback: bool = False  # True pour MTN MoMo (callback unique sans retry)

    @abstractmethod
    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Vérifie la validité réelle des clés API auprès du prestataire."""

    @abstractmethod
    async def create_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        *,
        amount: int,
        currency: str,
        country: str,
        description: str,
        return_url: str,
        cancel_url: str | None,
        customer: dict[str, str],
        idempotency_key: str,
        webhook_url: str,
        payment_method: str | None = None,
    ) -> ProviderPaymentResult:
        """@brief Crée une session/transaction chez le PSP et renvoie l'URL ou le statut push."""

    @abstractmethod
    async def get_payment_status(
        self, credentials: dict[str, str], mode: str, provider_reference: str
    ) -> str:
        """@brief Interroge l'API du PSP pour synchroniser le statut courant."""

    @abstractmethod
    def verify_and_parse_webhook(
        self,
        credentials: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> NormalizedWebhookEvent:
        """@brief Vérifie la signature HMAC (temps constant) et normalise l'événement."""

    @abstractmethod
    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Déclenche un remboursement total ou partiel si supporté par le PSP."""
```

> **Extension Pro (`payswitch-cloud`) :** les capacités **Trésorerie (`get_balance`)** et **Retraits (`initiate_payout`)** sont implémentées et appelées exclusivement dans le dépôt privé `payswitch-cloud` via des adaptateurs de capacité branchés sur le registre des connecteurs.

---

## 6. Matrice Déclarative Panafricaine V1 (`routing/matrix.yaml` — 16 Connecteurs avec API Solde)

```yaml
providers:
  # --- Super-Agrégateurs Panafricains ---
  flutterwave:
    currencies: [NGN, GHS, KES, UGX, TZS, ZAR, XOF, XAF, EGP, USD, EUR, GBP]
    countries: [NG, GH, KE, UG, TZ, ZA, CI, SN, CM, RW, ZM, MW, EG]
    methods: [mobile_money, card, bank_transfer, ussd]
    supports_balance: true
    credentials_schema: [secret_key, webhook_secret_hash]

  paystack:
    currencies: [NGN, GHS, KES, ZAR, XOF, USD]
    countries: [NG, GH, KE, ZA, CI]
    methods: [card, bank_transfer, mobile_money, ussd]
    supports_balance: true
    credentials_schema: [secret_key]

  pawapay:
    currencies: [XOF, XAF, KES, UGX, TZS, RWF, ZMW, GHS, CDF, SLE, MWK]
    countries: [BJ, CI, SN, BF, CM, CG, GA, CD, KE, UG, TZ, RW, ZM, GH, SL, MW, MZ]
    methods: [mobile_money]
    supports_balance: true
    credentials_schema: [api_token]

  # --- Afrique de l'Ouest (UEMOA & Anglophone) ---
  fedapay:
    currencies: [XOF]
    countries: [BJ, TG, CI, SN, BF, ML, NE, GW]
    methods: [mobile_money, card]
    supports_balance: true
    credentials_schema: [secret_key, webhook_secret]

  wave:
    currencies: [XOF, UGX, GMD]
    countries: [SN, CI, ML, BF, UG, GM]
    methods: [mobile_money, qr]
    supports_balance: true
    credentials_schema: [api_key, webhook_secret, country_code]

  paydunya:
    currencies: [XOF]
    countries: [SN, CI, BJ, TG, BF, ML]
    methods: [mobile_money, card]
    supports_balance: true
    credentials_schema: [master_key, private_key, token]

  monnify:
    currencies: [NGN]
    countries: [NG]
    methods: [bank_transfer, card, ussd]
    supports_balance: true
    credentials_schema: [api_key, client_secret, contract_code]

  hubtel:
    currencies: [GHS]
    countries: [GH]
    methods: [mobile_money, card]
    supports_balance: true
    credentials_schema: [client_id, client_secret, webhook_secret]

  # --- Afrique Centrale (CEMAC) ---
  notchpay:
    currencies: [XAF, XOF, EUR, USD]
    countries: [CM, GA, CG, TD, CF, GQ]
    methods: [mobile_money, card]
    supports_balance: true
    credentials_schema: [public_key, private_key, webhook_hash_key]

  campay:
    currencies: [XAF]
    countries: [CM]
    methods: [mobile_money]
    supports_balance: true
    credentials_schema: [permanent_token, webhook_key]

  # --- Afrique de l'Est ---
  mpesa:
    currencies: [KES, TZS]
    countries: [KE, TZ]
    methods: [mobile_money]
    supports_balance: true  # Asynchrone (ResultURL mis en cache)
    credentials_schema: [consumer_key, consumer_secret, shortcode, passkey, initiator_name, security_credential]

  chapa:
    currencies: [ETB, USD]
    countries: [ET]
    methods: [mobile_money, bank_transfer, card]
    supports_balance: true
    credentials_schema: [secret_key, webhook_secret]

  # --- Afrique du Nord (Maghreb) ---
  chargily:
    currencies: [DZD]
    countries: [DZ]
    methods: [card]  # CIB & Edahabia
    supports_balance: true
    credentials_schema: [secret_key]

  konnect:
    currencies: [TND, EUR, USD]
    countries: [TN]
    methods: [mobile_money, card]  # Flouci, e-DINAR, Cartes
    supports_balance: true
    credentials_schema: [api_key, receiver_wallet_id]

  # --- Opérateur Direct Panafricain ---
  mtn_momo:
    currencies: [XOF, XAF, UGX, GHS, ZMW, RWF, NGN]
    countries: [BJ, CI, CM, CG, GH, UG, RW, ZM, NG, GN, LR, SZ, SS, ZA]
    methods: [mobile_money]
    supports_balance: true
    requires_polling_fallback: true
    credentials_schema: [subscription_key, api_user, api_key, target_environment]

  # --- International / Diaspora ---
  stripe:
    currencies: [EUR, USD, GBP, CAD, CHF, XOF]
    countries: ["*"]
    methods: [card, apple_pay, google_pay, sepa_debit]
    supports_balance: true
    credentials_schema: [secret_key, webhook_secret]

default_priority_by_country:
  BJ: [fedapay, pawapay, paydunya, mtn_momo, stripe]
  CI: [wave, paystack, fedapay, pawapay, paydunya, flutterwave, stripe]
  SN: [wave, paydunya, fedapay, pawapay, flutterwave, stripe]
  TG: [fedapay, paydunya, stripe]
  NG: [paystack, flutterwave, monnify, stripe]
  GH: [paystack, hubtel, flutterwave, pawapay, mtn_momo, stripe]
  CM: [notchpay, campay, pawapay, mtn_momo, flutterwave, stripe]
  KE: [mpesa, paystack, flutterwave, pawapay, stripe]
  ET: [chapa, stripe]
  ZA: [paystack, flutterwave, stripe]
  DZ: [chargily, stripe]
  TN: [konnect, stripe]
  DEFAULT: [stripe, flutterwave, pawapay]
```

> **Règle de résolution :** Le moteur filtre d'abord les prestataires **actifs pour ce `tenant_id` et ce `mode`**, puis garde ceux qui supportent `(country, currency, payment_method?)`, puis les trie par `provider_configs.priority` (ou `default_priority_by_country` par défaut).
