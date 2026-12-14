# Contribuer à `PaySwitch` (Open Source : Apache-2.0)

Merci de contribuer au cœur Open Source de **PaySwitch** (orchestrateur de paiements panafricain & international).

---

## 1. Périmètre Open Source

* **Ce dépôt (`unedy-eq/payswitch`, Public, `Apache-2.0`) :** moteur hexagonal (`backend/`), connecteurs PSP (`backend/app/connectors/`), Dashboard Admin SPA (`frontend/`), serveur MCP OSS catalogue/YAML (`mcp/`), tests BDD/TDD et documentation technique (`docs/architecture/`).
* **Indépendance stricte :** aucune dépendance vers une extension commerciale externe ne doit être introduite dans ce dépôt.

---

## 2. Workflow Git & Branches

Ce dépôt suit un flux à **3 branches protégées** :

1. **`develop`** : branche d'intégration continue.
2. **`staging-qa`** (*Staging & QA*) : branche de recette fonctionnelle et d'audit sécurité.
3. **`main`** (**Production**) : code validé et tagué pour les releases (`v1.0.0`).

```text
<contributeur>/<sujet-court>  ──(PR)──>  develop  ──(PR)──>  staging-qa  ──(PR)──>  main
```

* Créez toujours votre branche depuis `develop` à jour.
* **Zéro push direct** sur `develop`, `staging-qa` ou `main` : ouvrez une **Pull Request** liée à votre Issue (`Closes #<id>`).
* Format de commit recommandé (*Conventional Commits*) : `feat(connector): add wave adapter and respx tests (Refs #15)`.

---

## 3. Qualité Code, Documentation & Tests

Avant d'ouvrir une Pull Request :

1. **Méthode BDD / TDD :** écrivez d'abord les tests (`respx` côté connecteurs, tests unitaires côté SPA), puis le code minimal propre.
2. **Norme Doxygen obligatoire :** toute classe, interface et fonction publique porte un bloc Doxygen (`"""@brief ... @param ... @return ... @throws ..."""` en Python, `/** @brief ... */` en TypeScript).
3. **Vérifications locales obligatoires :**
   ```bash
   # Backend Python
   cd backend
   uv run ruff check app tests
   uv run mypy app
   uv run pytest -v

   # Frontend SPA (< 100 KB gzip initial)
   cd frontend
   npm run typecheck
   npm run build
   ```
4. **Sécurité & Zéro Secret :** ne commitez jamais de fichier `.env`, de clé API réelle ou de token. Tout nouveau connecteur PSP doit lire le `raw_body` brut avant parsing JSON et utiliser `hmac.compare_digest` (temps constant) pour vérifier les signatures webhook.
