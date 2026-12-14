# 03 — Sécurité Red-Team, Conformité & Cadre Juridique (`PaySwitch` V1)

> Référentiel technique de validation sécurité et conformité avant toute mise en production `PaySwitch`.

---

## 1. Frontières Réglementaires Non Négociables

### 1.1 Hors Statut PSP / Établissement Financier (BCEAO / ACPR)
- **Invariant absolu :** `PaySwitch` est strictement un **outil logiciel d'orchestration technique (SaaS / Open Source)**.
- **Flux financier :** l'argent circule **toujours directement** de l'acheteur vers le compte FedaPay / CinetPay / KKiaPay / Stripe propre au marchand (architecture BYOK — *Bring Your Own Keys*).
- **Interdictions strictes dans le code et le produit :**
  - Jamais d'encaissement sur un compte bancaire ou Mobile Money appartenant à `unedy•`.
  - Jamais de séquestre (*escrow*), de portefeuille interne (*wallet*) ou de reversement manuel entre tiers.
  - Pour le module propriétaire **Retraits / Payouts (`payswitch-cloud`)**, les ordres de retrait sont déclenchés **exclusivement** via les clés API BYOK du marchand depuis son propre solde PSP vers ses propres comptes bénéficiaires ou destinataires autorisés.
- **Mentions CGU obligatoires :** le marchand reste seul titulaire de ses contrats PSP et seul responsable de son KYC, des litiges/chargebacks et des obligations LBC-FT (lutte anti-blanchiment).

### 1.2 Hors Périmètre PCI-DSS Lourd (Objectif SAQ-A)
- **Invariant absolu :** aucun numéro de carte bancaire (PAN), date d'expiration ou code CVV ne doit **jamais** être collecté, loggé ou transité par le backend Python `PaySwitch`.
- **Implémentation imposée :** utiliser exclusivement les pages de paiement hébergées / redirections / widgets tokenisés officiels des prestataires (`Stripe Checkout`, `FedaPay Checkout`, `CinetPay Checkout`, `KKiaPay Widget`).

### 1.3 Protection des Données Personnelles (APDP Bénin & RGPD Europe)
- **Minimisation stricte :** ne stocker que le strict nécessaire (`amount`, `currency`, `country`, `status`, `provider_reference`, `customer_email` optionnel).
- **Purge configurable :** tâche planifiée permettant d'anonymiser les données personnelles (`customer_email`, `metadata`) après une durée définie par le marchand (ex. 90 ou 365 jours).
- **Avant l'ouverture commerciale du Cloud :**
  - Déclaration / formalités auprès de l'**APDP (Bénin)** conformément au Code du Numérique.
  - Contrat de sous-traitance **DPA (RGPD)** pour les marchands européens/diaspora + hébergement sur région conforme (UE).
  - **Plafond de responsabilité contractuel** dans les CGU Cloud (limité aux derniers mois d'abonnement payés) + exclusion des dommages indirects.

---

## 2. Architecture Cryptographique & Gestion des Secrets

### 2.1 Chiffrement Enveloppé des Clés API BYOK (`core/crypto.py`)
- **Algorithme :** `AES-256-GCM` (librairie Python `cryptography`).
- **Clé maître :** injectée exclusivement via variable d'environnement `MASTER_ENCRYPTION_KEY` (32 octets base64) en MVP, puis via **AWS/GCP KMS** en Cloud production.
- **Format stocké en base (`BYTEA`) :** `nonce (12 octets) || ciphertext || auth_tag (16 octets)` + **AAD** (*Associated Authenticated Data*) lié à `tenant_id + ":" + provider` (empêche de copier-coller un blob chiffré d'un tenant vers un autre !).
- **Rotation de clé :** colonne `key_version` permettant de déchiffrer avec l'ancienne clé et rechiffrer progressivement avec la nouvelle sans coupure de service.
- **Affichage UI :** les clés ne sont **jamais** retournées en clair par l'API après enregistrement (`masked_hint` uniquement).

### 2.2 Clés API Unifiées (`ps_live_...` / `ps_test_...`)
- Entropie minimale : `256 bits` générés via `secrets.token_urlsafe(32)`.
- Stockage en base : **hash `SHA-256` uniquement** (`key_hash`), jamais en clair.
- Vérification : comparaison en temps constant (`hmac.compare_digest`).
- Recommandation affichée dans le Dashboard : inciter les marchands à fournir des **clés PSP restreintes** (sans droit de retrait/virement lorsque le PSP le supporte, ex. Stripe *Restricted Keys*).

### 2.3 Générateur d'Entropie Hybride (« Hybrid ChaosPool » — `core/entropy.py`)
Inspiré du système *LavaRand* de Cloudflare et conforme au principe **NIST SP 800-90A/B/C (*Entropy Mixing*)**, PaySwitch renforce la génération aléatoire cryptographique sans **jamais** affaiblir le CSPRNG du noyau OS :

- **Formule de mélange obligatoire (`HKDF-SHA256` / `SHA3-512`) :**
  $$\text{Random}_{\text{final}} = \text{HKDF-SHA256}\big(\text{IKM} = \texttt{os.urandom(64)} \parallel \text{ChaosPool} \parallel \text{Jitter}_{\text{ns}},\ \text{salt} = \text{Beacon}_{\text{externe}}\big)$$
- **Garantie mathématique (Zero-Trust sur sources externes) :** `os.urandom(64)` est **toujours** injecté à chaque tirage. Même si une source externe est compromise, biaisée ou hors ligne, la qualité cryptographique reste au moins égale à `os.urandom`.
- **Architecture évolutive par couches (plugins d'entropie) :**
  - **V1 (Socle immédiat) :** `Couche 0` (`os.urandom(64)` noyau/matériel) + `Couche 1` (micro-jitter local `time.perf_counter_ns()` CPU/mémoire/requêtes, 100 % hors-ligne) + `Couche 2` (collecteur asynchrone non-bloquant vers **drand / League of Entropy**, timeout `2 s`, rafraîchi toutes les 60 s en tâche de fond, désactivable en environnement *air-gapped*).
  - **Évolutions progressives (V1.5 / V2) :** ajout de sources quantiques (**ANU QRNG**, **NIST Randomness Beacon**) et plugins physiques locaux *« Mode LavaRand »* (frame bruitée webcam/capteur CMOS hashée en `SHA3-512` sans stockage d'image, bruit thermique micro, dongle TRNG USB `/dev/hwrng` / `ChaosKey`).
- **Usages dans PaySwitch :** génération des clés API (`ps_live_`/`ps_test_`), des secrets HMAC webhooks sortants, des nonces `AES-256-GCM` (96 bits), des clés de données (DEK) et des tokens de session Admin.

---

## 3. Checklist d'Audit Sécurité Red-Team (Avant chaque Release)

Chaque point ci-dessous doit être vérifié par un membre de l'équipe Sécurité qui n'a **pas** écrit le code :

| # | Catégorie | Contrôle obligatoire | Test de validation |
|---|---|---|---|
| `S-01` | **IDOR / Multi-Tenant** | Toutes les requêtes SQL filtrent systématiquement par `tenant_id` issu du token authentifié (jamais du body/URL). | Test automatisé : Tenant A tente `GET/POST/DELETE` sur un ID du Tenant B → `403` / `404`. |
| `S-02` | **Idempotence & Race Conditions** | Verrou pessimiste `SELECT ... FOR UPDATE` + contrainte `UNIQUE (tenant_id, idempotency_key)`. | Test de charge : 10 requêtes simultanées même `Idempotency-Key` → exactement 1 paiement créé. |
| `S-03` | **Webhooks Entrants** | Signature vérifiée sur le `raw_body` avec `hmac.compare_digest` ; tolérance anti-replay `<= 5 min` si timestamp fourni. | Webhook forgé ou altéré d'1 octet → rejet `401` immédiat. |
| `S-04` | **SSRF sur Webhooks Sortants** | L'URL `webhook_url` du marchand est validée en HTTPS uniquement et bloquée vers les IP privées (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254`, `::1`, localhost). | Saisie `http://169.254.169.254/latest/meta-data` → rejet `400` immédiat. |
| `S-05` | **Zéro Fuite de Secrets** | Filtre de logging masquant `Authorization`, `secret_key`, `private_key`, `ps_live_`, `sk_live_`. | Inspection complète des logs après création/erreur → zéro secret visible. |
| `S-06` | **Rate Limiting** | Limite par clé API et par IP sur `/v1/payments`, `/v1/admin/*` et `/v1/webhooks/inbound/*` via Redis. | Rafale > quota → HTTP `429` avec `Retry-After`. |
| `S-07` | **En-têtes & CORS** | `HSTS`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, CORS strict sur le Dashboard uniquement. | Audit headers HTTP en staging. |
| `S-08` | **AuditLog** | Toute création/modification/révocation de clé ou règle écrit dans `audit_logs` avec `ip_hash`. | Vérification en base après chaque action admin. |
| `S-09` | **Entropie Hybride (`ChaosPool`)** | `os.urandom(64)` toujours mixé via `HKDF-SHA256` ; aucun appel externe bloquant sur le chemin critique ; dégradation gracieuse si source externe hors ligne. | Test unitaire : simulation coupure réseau `drand` → latence `< 1 ms` et entropie valide ; deux tirages successifs jamais identiques. |
| `S-10` | **Retraits / Payouts (`payswitch-cloud`)** | Double authentification (`2FA/TOTP`) obligatoire + RBAC `Owner/Admin` uniquement + `Idempotency-Key` + verrou `FOR UPDATE` + plafond journalier + `IP Whitelist` + séparation stricte des clés scope *Payin* vs *Payout* + `AuditLog` immuable. | Tentative de retrait sans 2FA, par rôle `Finance`, ou en double appel concurrent → rejet `403`/`409` et exactement 0 ou 1 retrait exécuté. |
