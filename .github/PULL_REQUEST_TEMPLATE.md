## Résumé

Closes #

Décrivez brièvement ce qui a été implémenté ou corrigé.

## Branches & Périmètre

- Cible : `develop` / `staging-qa` / `main`
- Rôle : Backend Core / Connecteur Lot A / Connecteur Lot B / Frontend OSS / MCP / QA / Red-Team

## Check-list Obligatoire avant Revue

- [ ] **BDD / TDD :** tests ajoutés/mis à jour (`respx` / `pytest` / `vitest`) et passent au vert
- [ ] **Qualité :** `ruff check`, `mypy app`, `npm run typecheck && npm run build` passent sans erreur
- [ ] **Doxygen :** toutes les classes et fonctions publiques ajoutées/modifiées sont documentées (`@brief`, `@param`, `@return`)
- [ ] **Frontière Open-Core :** zéro logique commerciale `payswitch-cloud` ni secret `.env` dans ce diff
- [ ] **Sécurité anti-interception (si applicable) :** `raw_body` brut, `hmac.compare_digest`, validation HTTPS / anti-SSRF, zéro fuite de secret dans les logs
