# Gabarit de connecteur PSP (`_template`)

Ce dossier sert de modèle pour créer un nouveau connecteur Open Source PaySwitch. Il est ignoré automatiquement par `ProviderRegistry.discover_from_directory` grâce au préfixe `_`.

1. Copiez `backend/app/connectors/_template/` vers `backend/app/connectors/<slug>/` (slug en minuscules sans préfixe `_`).
2. Renseignez `manifest.yaml` (pays ISO, devises, méthodes, `credentials_schema`, `supports_balance: false`, `supports_payout: false`).
3. Implémentez `adapter.py` en héritant de `BasePaymentProvider` et en exposant `create_adapter(manifest, **deps)`.
4. Vérifiez toujours la signature webhook en temps constant (`hmac.compare_digest`) sur `raw_body` avant tout appel à `json.loads`.
5. Adaptez `tests/test_contract.py` avec vos mocks `respx` et exécutez la validation :

```bash
cd backend && uv run pytest -v && uv run ruff check app tests && uv run mypy app
```
