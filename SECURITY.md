# Politique de Sécurité : `PaySwitch`

## 1. Principes d'Architecture & Normes Appliquées

* **Hors périmètre PCI-DSS carte (objectif SAQ-A) :** aucun numéro de carte (PAN), date d'expiration ou CVV n'est jamais collecté, loggé ou stocké par `PaySwitch`.
* **Chiffrement au repos :** clés API BYOK des marchands chiffrées en `AES-256-GCM` avec AAD strict lié à `tenant_id:provider` et rotation via `key_version`.
* **Entropie hybride :** génération des secrets, clés API (`ps_live_`/`ps_test_`) et nonces AES-GCM via `HybridChaosPool` (`os.urandom(64)` + micro-jitter + balise `drand` mixés par `SHA3-512` / `HKDF-SHA256`).
* **Transport & anti-interception :** TLS `1.2+` minimum (préférence `TLS 1.3`) avec vérification stricte des certificats (`follow_redirects=False`), validation HTTPS des URLs de retour et des webhooks sortants (anti-SSRF), `HSTS`, `CSP`, `X-Frame-Options: DENY`, `Cache-Control: no-store`.
* **Webhooks & concurrence :** signatures `HMAC-SHA256` / `RFC-9421` vérifiées sur le `raw_body` brut en temps constant (`hmac.compare_digest`), transitions transactionnelles sous verrou PostgreSQL `SELECT ... FOR UPDATE`.
* **Audit Red-Team indépendant :** check-list complète `S-01` à `S-10` documentée dans [`docs/architecture/03-securite-conformite-et-juridique.md`](docs/architecture/03-securite-conformite-et-juridique.md).

## 2. Signaler une Vulnérabilité

**N'ouvrez pas d'Issue publique pour une faille de sécurité.**

Envoyez un rapport détaillé (étapes de reproduction, impact, correctif suggéré si disponible) à l'équipe sécurité Unedy :
* Email : `urielhgb7@gmail.com` (objet : `[SECURITY][PaySwitch] Description courte`)
* Nous accusons réception sous **48 heures** et coordonnons la correction avant toute divulgation publique.
