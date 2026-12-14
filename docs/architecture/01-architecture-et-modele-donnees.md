# 01 : Architecture Système v2 (Hexagonale, Plugin-per-Folder & Zéro-Pause)

> Document de référence technique pour l'équipe d'ingénierie `unedy•` et les contributeurs Open Source. Toute implémentation backend/frontend doit respecter strictement ces invariants.

---

## 1. Vue d'ensemble de l'architecture

`PaySwitch` est conçu comme un **orchestrateur de paiements modulaire, stateless côté API, 100 % autonome (zéro dépendance centrale) et résilient (« zéro pause »)** selon un modèle Open-Core à **2 dépôts strictement séparés** :
- **Dépôt 1 (`payswitch`, Open Source `Apache-2.0`) :** cœur hexagonal, auto-découverte des plugins PSP par dossier (`16` connecteurs V1), routage, Circuit Breaker (`< 10 ms`), Transactional Outbox (Mode Solo sans Redis par défaut), Dashboard OSS statique (`Vite 6 + React 19 + TypeScript`, `< 100 KB` gzip).
- **Dépôt 2 (`payswitch-cloud`, Privé `unedy•`, bases livrées dès J+14) :** se greffe via les *Extension Ports* (`entry_points`) du cœur pour fournir dès la V1 la **Trésorerie Consolidée** (solde total reçu par devise, soldes temps réel respectifs par PSP, volume transité, `%` transactions & `%` montants par PSP, taux de succès) et l'**Initiation de Retraits (`Payouts` 2FA)**, puis en V1.1 le *Smart Routing*, le Checkout 3G, le KMS managé et le SaaS multi-org.

```text
                       ┌────────────────────────────────────────────┐
                       │   Dashboard Admin OSS (Vite + React + TS)  │
                       │  SPA <100 KB · BYOK · Règles · Logs/Replay │
                       └─────────────────────┬──────────────────────┘
                                             │ HTTPS / REST
                                             ▼
┌─────────────────────┐  POST /v1/payments  ┌────────────────────────────────────┐
│  Site / App Client  │ ──────────────────► │  API Core Hexagonale (FastAPI)     │
│  (SDK JS / Python)  │ ◄────────────────── │  Auth SHA-256 · Idempotence · Rate │
└──────────▲──────────┘  checkout_url + id  │  AES-256-GCM · ChaosPool · Router  │
           │                                │  Circuit Breaker (< 10 ms failover)│
           │ Webhook normalisé              └─────────┬───────────────┬──────────┘
           │ (HMAC-SHA256 + 5 retries)                │               │
┌──────────┴──────────┐                     ┌─────────▼──────┐  ┌─────▼────────────┐
│  Dispatcher Async   │◄── Outbox PG / ─────┤  PostgreSQL 16 │  │ Connectors (16)  │
│  Mode Solo (intégré)│    Redis + ARQ      │  (6 tables +   │  │ Plugin-per-Folder│
│  ou HA (Workers N)  │                     │   FOR UPDATE   │  │ manifest.yaml +  │
└─────────────────────┘                     │   + Outbox)    │  │ adapter.py pur   │
                                            └────────────────┘  └────────┬─────────┘
           ▲                                                             │ HTTPS (httpx async)
           │ Extension Ports (sans code Pro dans OSS)                    ▼
┌──────────┴─────────────────────────────────────────┐           [Fonds directs vers
│  Repo 2 Privé : payswitch-cloud (Non Open-Source)  │            compte marchand]
│  • Trésorerie & Soldes respectifs par PSP          │
│  • Volume transité, % tx & % montants, Taux succès │
│  • Initiation de Retraits (Payouts 2FA)            │
│  • Smart Routing · Checkout 3G · Alertes · KMS     │
└────────────────────────────────────────────────────┘
```

### Principes architecturaux non négociables (Zéro-Pause & Autonomie)
1. **Zéro Dépendance Centrale (*Zero Phone-Home*) :** une instance déployée par un tiers fonctionne à vie de manière autonome sans jamais contacter un serveur `unedy•` (ni licence en ligne, ni télémétrie obligatoire ; `drand` reste optionnel avec repli instantané `os.urandom`).
2. **2 Modes de Déploiement avec le même code :**
   - **Mode Solo (prioritaire V1 et hébergement gratuit `0 €/mois` : 1 API + PostgreSQL seul, sans Redis) :** les webhooks sortants, retries et tâches différées (polling MTN MoMo, expiration `PENDING -> EXPIRED`) utilisent `webhook_deliveries` comme **Transactional Outbox** (`SELECT ... FOR UPDATE SKIP LOCKED` + backoff avec jitter + *graceful shutdown*).
   - **Mode HA (N API + PostgreSQL + Redis 7 + N Workers ARQ) :** passage à l'échelle horizontal sans réécriture ni perte de messages.
3. **Résilience Zéro-Pause (`CircuitBreaker` + `Bulkhead` + `TokenCache`) :**
   - **Circuit Breaker partagé (`CircuitStateStorePort`) :** en mémoire en Mode Solo, sur Redis en Mode HA (`CLOSED` → `OPEN` → `HALF_OPEN`), bascule en **`< 10 ms`** si un PSP échoue.
   - **Bulkhead par PSP & Pool HTTP unique (`httpx.AsyncClient` dans `lifespan`) :** limite la concurrence par PSP pour qu'un agrégateur lent ne bloque jamais les autres PSP.
   - **Cache OAuth (`TokenCachePort`) :** met en cache les tokens temporaires (MTN MoMo, M-Pesa, Monnify, Pesapal, AzamPay) avec marge d'expiration pour éviter les doubles appels et le rate-limit `429`.
4. **Webhooks Entrants Multi-Stratégies :** supporte à la fois `POST /v1/webhooks/inbound/{provider}/{tenant_id}` et la route globale `POST /v1/webhooks/inbound/{provider}` (résolution par `(provider, provider_reference)` pour les PSP à URL de callback unique).
5. **Plugin-per-Folder pur & auto-découvert :** chaque PSP vit dans `connectors/<slug>/` (`manifest.yaml` + `adapter.py` + `README.md` + `tests/`) sans aucune dépendance envers FastAPI, PostgreSQL ou Redis. Chaque connecteur expose un helper HTTP/Auth réutilisable par `payswitch-cloud`.
6. **4 Ports d'Extension stricts vers `payswitch-cloud` :** `RouterExtensionPort`, `SecretCipherPort`, `AppExtensionHook` (`entry_points`) et réutilisation des helpers auth des connecteurs : zéro code de soldes, analytics ou retraits (Payouts) dans le dépôt Open Source.

---

## 2. Arborescence cible du dépôt Open Source (Architecture Hexagonale v2)

```text
payswitch/
├── README.md
├── CONTRIBUTING.md
├── LICENSE                              # Apache-2.0 (cœur Open Source)
├── .env.example
├── docker-compose.yml                   # Déploiement 1-clic (Mode Solo sans Redis ou HA complet)
├── docs/
│   └── architecture/
│       ├── 01-architecture-et-modele-donnees.md
│       ├── 02-contrats-api-et-adapters.md
│       ├── 03-securite-conformite-et-juridique.md
│       └── 04-catalogue-psp-afrique.md     # Audit complet des 30 PSP (16 V1 + 14 V2)
├── backend/                             # Python 3.12+ / FastAPI / uv
│   ├── pyproject.toml
│   ├── app/
│   │   ├── domain/                      # Couche 1 : Pur Python (zéro dépendance framework)
│   │   │   ├── entities.py              # Payment, ProviderManifest, CircuitState
│   │   │   ├── currencies.py            # Table précision ISO 4217 (0, 2 et 3 décimales)
│   │   │   ├── state_machine.py         # Règles de transitions strictes
│   │   │   ├── circuit_breaker.py       # Circuit Breaker + Bulkhead par PSP
│   │   │   └── ports.py                 # Ports abstraits (PaymentProvider, TokenCache, CircuitStore, Outbox, Extensions)
│   │   ├── application/                 # Couche 2 : Cas d'usage métier
│   │   │   ├── initiate_payment.py      # Routage Pays × Devise × Méthode + bascule Circuit Breaker
│   │   │   ├── process_webhook.py       # Normalisation entrante (avec ou sans tenant_id) + Outbox
│   │   │   ├── dispatch_outbox.py       # Boucle retries exponentiels + polling MTN MoMo
│   │   │   └── plugin_loader.py         # Découverte automatique connectors/*/manifest.yaml + entry_points
│   │   ├── connectors/                  # Couche 3 : 16 dossiers PSP autonomes V1
│   │   │   ├── flutterwave/             # manifest.yaml + adapter.py + README.md + tests/
│   │   │   ├── paystack/
│   │   │   ├── pawapay/
│   │   │   ├── fedapay/
│   │   │   ├── wave/
│   │   │   ├── paydunya/
│   │   │   ├── monnify/
│   │   │   ├── hubtel/
│   │   │   ├── notchpay/
│   │   │   ├── campay/
│   │   │   ├── mpesa/
│   │   │   ├── chapa/
│   │   │   ├── chargily/
│   │   │   ├── konnect/
│   │   │   ├── mtn_momo/
│   │   │   └── stripe/
│   │   └── infrastructure/              # Couche 4 : Adaptateurs techniques remplaçables
│   │       ├── config.py                # Pydantic BaseSettings
│   │       ├── resilience/              # HttpClientPool, InMemory/Redis CircuitStore & TokenCache
│   │       ├── security/
│   │       │   ├── crypto.py            # AES-256-GCM (SecretCipherPort) + AAD + rotation key_version
│   │       │   ├── entropy.py           # Hybrid ChaosPool (os.urandom + jitter + drand optionnel)
│   │       │   ├── auth.py              # Clés API SHA-256 + HMAC temps constant + anti-SSRF
│   │       │   └── rate_limit.py        # Sliding window Redis + fallback mémoire Solo
│   │       ├── persistence/
│   │       │   ├── database.py          # SQLAlchemy 2.0 async engine
│   │       │   ├── models.py            # 6 tables PostgreSQL (+ payment_method, index Outbox)
│   │       │   └── outbox_worker.py     # Runner Solo intégré + mode worker ARQ HA + graceful shutdown
│   │       └── http/
│   │           ├── main.py              # App factory FastAPI + montage extensions Pro externes
│   │           └── v1/                  # payments, providers, catalog, routing, api_keys, webhooks, health
│   ├── migrations/                      # Alembic
│   └── tests/                           # Pytest (socle, sécurité, suite de contrat commune 16 PSP)
├── dashboard/                           # Dashboard Admin OSS Vite + React 19 + TS (SPA < 100 KB gzip)
└── sdks/                                # Clients légers JS/Python (conditionnel J11-J12 ou V1.0.1)
    ├── js/                              # Package @payswitch/sdk (TypeScript)
    └── python/                          # Package payswitch-python
```

---

## 3. Modèle de Données PostgreSQL (6 Tables)

Toutes les clés primaires sont des **UUIDv7** (ou `UUID` natifs PostgreSQL) pour éviter l'énumération d'IDs (anti-IDOR) tout en gardant un index B-Tree performant. Tous les montants sont stockés en **entier `BIGINT` (plus petite unité monétaire)** : ex. `15000` pour `15 000 XOF` (`0` décimale), `1999` pour `19,99 EUR` (`2` décimales) ou `25000` pour `25,000 TND` (`3` décimales / millimes) : **jamais de `FLOAT`**.

### 3.1 `tenants` (Workspaces Marchands)
| Colonne | Type | Contraintes | Description |
|---|---|---|---|
| `id` | `UUID` | `PK` | Identifiant unique du workspace |
| `name` | `VARCHAR(120)` | `NOT NULL` | Nom du marchand / projet |
| `slug` | `VARCHAR(80)` | `UNIQUE NOT NULL` | Identifiant lisible |
| `plan` | `VARCHAR(20)` | `NOT NULL DEFAULT 'oss'` | `oss` \| `starter` \| `growth` \| `pro` \| `enterprise` |
| `webhook_url` | `TEXT` | `NULL` | URL HTTPS cible du marchand pour les webhooks sortants |
| `webhook_secret_enc` | `BYTEA` | `NULL` | Secret HMAC sortant chiffré `AES-256-GCM` |
| `is_active` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | Suspension d'urgence possible |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Date création |

### 3.2 `api_keys` (Clés API Unifiées Marchands)
| Colonne | Type | Contraintes | Description |
|---|---|---|---|
| `id` | `UUID` | `PK` | Identifiant |
| `tenant_id` | `UUID` | `FK -> tenants.id ON DELETE CASCADE` | Propriétaire strict |
| `name` | `VARCHAR(80)` | `NOT NULL` | Libellé (ex. `Prod Site E-commerce`) |
| `mode` | `VARCHAR(10)` | `NOT NULL` | `test` \| `live` |
| `key_prefix` | `VARCHAR(16)` | `NOT NULL` | Ex. `ps_live_8f2a` (affiché dans l'UI) |
| `key_hash` | `CHAR(64)` | `UNIQUE NOT NULL` | Hash `SHA-256` de la clé complète (jamais en clair) |
| `last_used_at` | `TIMESTAMPTZ` | `NULL` | Dernier appel API |
| `revoked_at` | `TIMESTAMPTZ` | `NULL` | Révocation immédiate |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Date création |

### 3.3 `provider_configs` (Coffre de Clés BYOK par Prestataire)
| Colonne | Type | Contraintes | Description |
|---|---|---|---|
| `id` | `UUID` | `PK` | Identifiant |
| `tenant_id` | `UUID` | `FK -> tenants.id ON DELETE CASCADE` | Propriétaire strict |
| `provider` | `VARCHAR(30)` | `NOT NULL` | Identifiant slug du connecteur (les 16 V1 : `flutterwave`, `paystack`, `pawapay`, `fedapay`, `wave`, `paydunya`, `monnify`, `hubtel`, `notchpay`, `campay`, `mpesa`, `chapa`, `chargily`, `konnect`, `mtn_momo`, `stripe` + futurs plugins V2) |
| `mode` | `VARCHAR(10)` | `NOT NULL` | `test` \| `live` |
| `encrypted_credentials` | `BYTEA` | `NOT NULL` | JSON des clés PSP chiffré `AES-256-GCM` (`nonce + ciphertext + tag`) |
| `key_version` | `SMALLINT` | `NOT NULL DEFAULT 1` | Version de la `MASTER_ENCRYPTION_KEY` (rotation sans coupure) |
| `masked_hint` | `VARCHAR(24)` | `NOT NULL` | Ex. `sk_live_****9c1d` (pour l'UI) |
| `priority` | `SMALLINT` | `NOT NULL DEFAULT 10` | Ordre de priorité (plus petit = prioritaire) |
| `supported_countries` | `JSONB` | `NOT NULL DEFAULT '[]'` | Surcharge optionnelle ex. `["BJ", "TG", "CI"]` |
| `is_active` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Activé uniquement après test de connexion OK |
| `last_health_check_at` | `TIMESTAMPTZ` | `NULL` | Dernier test de connexion |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Date création |

- **Contrainte d'unicité :** `UNIQUE (tenant_id, provider, mode)`.

### 3.4 `payments` (Transactions Unifiées)
| Colonne | Type | Contraintes | Description |
|---|---|---|---|
| `id` | `UUID` | `PK` | Identifiant public `pay_...` |
| `tenant_id` | `UUID` | `FK -> tenants.id` | Propriétaire strict |
| `idempotency_key` | `VARCHAR(128)` | `NOT NULL` | Anti-double paiement |
| `mode` | `VARCHAR(10)` | `NOT NULL` | `test` \| `live` |
| `amount` | `BIGINT` | `NOT NULL CHECK (amount > 0)` | Montant en plus petite unité |
| `currency` | `CHAR(3)` | `NOT NULL` | ISO 4217 (`XOF`, `EUR`, `USD`, `XAF`, `TND`...) |
| `country` | `CHAR(2)` | `NOT NULL` | ISO 3166-1 alpha-2 (`BJ`, `CI`, `SN`, `FR`, etc.) |
| `payment_method` | `VARCHAR(30)` | `NULL` | Moyen ciblé (`mobile_money`, `card`, `bank_transfer`, `ussd`, `qr`) |
| `status` | `VARCHAR(20)` | `NOT NULL` | `CREATED` \| `PENDING` \| `SUCCEEDED` \| `FAILED` \| `EXPIRED` \| `REFUNDED` |
| `provider` | `VARCHAR(30)` | `NOT NULL` | Prestataire finalement retenu |
| `provider_reference` | `VARCHAR(150)` | `NULL` | ID de transaction côté PSP |
| `provider_fee` | `BIGINT` | `NULL` | Commission prélevée par le PSP (si exposée) |
| `net_amount` | `BIGINT` | `NULL` | Montant net crédité au marchand (si exposé) |
| `checkout_url` | `TEXT` | `NULL` | URL de redirection officielle du PSP |
| `failover_history` | `JSONB` | `NOT NULL DEFAULT '[]'` | Trace des tentatives en cas de bascule auto |
| `customer_email` | `VARCHAR(180)` | `NULL` | Donnée minimale (purgeable RGPD/APDP) |
| `customer_phone_hash` | `CHAR(64)` | `NULL` | Hash anonymisé si besoin analytics |
| `metadata` | `JSONB` | `NOT NULL DEFAULT '{}'` | Métadonnées libres du marchand (ex. `order_id`) |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Date création |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Dernière mise à jour |

- **Contraintes & Index critiques :**
  - `UNIQUE (tenant_id, idempotency_key)` (garantit l'idempotence au niveau DB).
  - `INDEX idx_payments_provider_ref (provider, provider_reference)` (lookup rapide des webhooks entrants).
  - `INDEX idx_payments_tenant_created (tenant_id, created_at DESC)` (pagination dashboard).

### 3.5 `webhook_deliveries` (Traçabilité Webhooks Sortants)
| Colonne | Type | Contraintes | Description |
|---|---|---|---|
| `id` | `UUID` | `PK` | Identifiant événement (`evt_...`) |
| `tenant_id` | `UUID` | `FK -> tenants.id` | Destinataire |
| `payment_id` | `UUID` | `FK -> payments.id` | Transaction liée |
| `event_type` | `VARCHAR(40)` | `NOT NULL` | `payment.succeeded` \| `payment.failed` \| `payment.refunded` |
| `payload` | `JSONB` | `NOT NULL` | Payload normalisé exact envoyé |
| `status` | `VARCHAR(20)` | `NOT NULL` | `QUEUED` \| `DELIVERED` \| `RETRYING` \| `DEAD_LETTER` |
| `attempts` | `SMALLINT` | `NOT NULL DEFAULT 0` | Nombre de tentatives effectuées (max 5) |
| `last_http_status` | `SMALLINT` | `NULL` | Dernier code HTTP retourné par le client |
| `next_retry_at` | `TIMESTAMPTZ` | `NULL` | Date prochaine tentative (10s, 60s, 5m, 30m, 2h + jitter) |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Date création |

- **Index Outbox :** `INDEX idx_webhook_deliveries_outbox (status, next_retry_at)` pour traitement rapide `FOR UPDATE SKIP LOCKED` en `< 5 ms`.

### 3.6 `audit_logs` (Journal de Sécurité Immuable)
| Colonne | Type | Contraintes | Description |
|---|---|---|---|
| `id` | `UUID` | `PK` | Identifiant |
| `tenant_id` | `UUID` | `NULL` | Workspace concerné |
| `actor_id` | `VARCHAR(120)` | `NOT NULL` | Utilisateur ou clé API ayant agi |
| `action` | `VARCHAR(60)` | `NOT NULL` | Ex. `provider.key_updated`, `api_key.revoked`, `routing.changed` |
| `resource_id` | `VARCHAR(120)` | `NULL` | ID de l'objet touché |
| `ip_hash` | `CHAR(64)` | `NULL` | IP anonymisée (`SHA-256` + sel) |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Horodatage |

---

## 4. Machine à États Stricte des Paiements

Toute mise à jour de `payments.status` doit s'exécuter dans une transaction PostgreSQL avec verrou pessimiste (`SELECT ... FROM payments WHERE id = :id FOR UPDATE`) :

```text
CREATED ──► PENDING ──► SUCCEEDED ──► REFUNDED
              │
              ├──► FAILED
              └──► EXPIRED
```

- **Transitions terminales protégées :** une transaction `SUCCEEDED` ne peut **jamais** repasser en `PENDING`, `FAILED` ou `EXPIRED` (même si un webhook en retard ou dupliqué arrive).
- **Double réception du même webhook `SUCCEEDED` :** la seconde est ignorée proprement (HTTP `200 OK` retourné au PSP, zéro double webhook envoyé au marchand).
