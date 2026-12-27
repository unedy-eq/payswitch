# PaySwitch

> **Orchestrateur de paiements Open-Core panafricain et international (54 pays cibles, 5 régions d'Afrique + Diaspora).**

Connectez vos propres clés API de paiement (**16 connecteurs V1** : `Flutterwave`, `Paystack`, `PawaPay`, `FedaPay`, `Wave`, `PayDunya`, `Monnify`, `Hubtel`, `NotchPay`, `CamPay`, `M-Pesa Daraja`, `Chapa`, `Chargily Pay`, `Konnect`, `MTN MoMo`, `Stripe`), obtenez **une seule clé API unifiée**, et laissez le moteur router automatiquement chaque paiement selon le pays, la devise et le moyen de paiement, avec **normalisation des webhooks**, **Circuit Breaker zéro-pause (`< 10 ms`)** et **bascule de résilience**.

---

## 1. Documentation Technique (Open Source)

- **Architecture Système & Modèle de Données (PostgreSQL) :** [`docs/architecture/01-architecture-et-modele-donnees.md`](docs/architecture/01-architecture-et-modele-donnees.md)
- **Contrats d'API Officiels, Webhooks & Adapters PSP :** [`docs/architecture/02-contrats-api-et-adapters.md`](docs/architecture/02-contrats-api-et-adapters.md)
- **Sécurité, Cryptographie & Conformité :** [`docs/architecture/03-securite-conformite-et-juridique.md`](docs/architecture/03-securite-conformite-et-juridique.md)
- **Catalogue Technique des 30 PSP Africains & Diaspora (16 V1 + 14 V2) :** [`docs/architecture/04-catalogue-psp-afrique.md`](docs/architecture/04-catalogue-psp-afrique.md)
- **Intégration PSP Vague 1 (`fedapay`, `kkiapay`, `cinetpay`), Checkout & Extension de Routage :** [`docs/architecture/05-integration-psp-vague1-et-checkout.md`](docs/architecture/05-integration-psp-vague1-et-checkout.md)
- **Contribuer & Sécurité :** [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

---

## 2. Stack Technique

| Couche | Technologies |
|---|---|
| **Backend Core** | Python `3.12+`, `FastAPI`, `Pydantic v2`, `httpx` (async, `TLS 1.2+`/`1.3`), `uv` |
| **Base de données** | `PostgreSQL 16`, `SQLAlchemy 2.0` (async / `asyncpg`), `Alembic` |
| **File de Webhooks & Résilience** | **Mode Solo sans Redis** (`Transactional Outbox` PostgreSQL `FOR UPDATE SKIP LOCKED` + `Circuit Breaker` mémoire) ou **Mode HA** (`Redis 7 + ARQ`) |
| **Sécurité** | `cryptography` (`AES-256-GCM` + AAD), `HybridChaosPool` (`HKDF-SHA256`), `SHA-256`, `hmac.compare_digest`, `CSP`/`HSTS` |
| **Dashboard Admin OSS** | **SPA statique `Vite 6 + React 19 + TypeScript strict`** (`< 100 KB` gzipped initial, zéro serveur SSR Node) |
| **Serveur MCP OSS (`mcp/`)** | Serveur MCP stdio `payswitch-mcp-oss` (catalogue YAML & validation de manifests PSP pour agents de code) |
| **Déploiement** | `Docker` + hébergement léger `Mode Solo` sans Redis |

---

## 3. Workflow Git & Licence

- **Branches :** `develop` (intégration) -> `staging-qa` (Staging & QA) -> `main` (Production).
- **Contributions :** toute modification passe par une **Pull Request** vers `develop` avec tests verts (`ruff`, `mypy`, `pytest`, `vite build`) et revue de code.
- **Zéro secret dans le code :** copiez [`.env.example`](.env.example) vers `.env` (jamais commité).
- **Licence :** ce dépôt est distribué sous licence **`Apache-2.0`** ([`LICENSE`](LICENSE)). Les extensions commerciales optionnelles se branchent uniquement de l'extérieur via les *Extension Ports* Python (`entry_points`).
