# 05 - Integration PSP Vague 1 (`fedapay`, `kkiapay`, `cinetpay`), Checkout Heberge et Extension de Routage

> **Statut :** Specification technique source de verite (Stage 1A - Architecture).
> **Licence & Perimetre :** Coeur Open Source `payswitch` (`Apache-2.0`). Aucun composant proprietaire n'est requis : ce coeur fonctionne de facon 100 % autonome.

---

## 1. Decision GitHub-First & Audit Licences SPDX

Une veille GitHub-First (`scout.mjs --lang python --context commercial`) et une revue de la documentation officielle ont ete menees pour les trois connecteurs :

| Connecteur | Resultats Python GitHub | Licences SPDX | Decision |
|---|---|---|---|
| **FedaPay** | 7 depots (`fedapay/fedapay-odoo`, etc.) | `NONE` / `NOASSERTION` (tous droits reserves) | **Rejet SDK tiers** -> implementation pure `httpx` + stdlib |
| **KKiaPay** | 6 depots (`PythonBenin/kkiapay-python`, etc.) | `NONE` (inactif > 1300 j) | **Rejet SDK tiers** -> implementation pure `httpx` + stdlib |
| **CinetPay** | 14 depots (`amaniCinetpay/SDK_api_paiement_cinetpay`, etc.) | 1 depot `MIT` inactif > 1900 j (v1), autres `NONE` | **Rejet SDK tiers** -> implementation pure `httpx` + stdlib |

**Choix retenu :** trois dossiers autonomes sous `backend/app/connectors/{fedapay,kkiapay,cinetpay}/` suivant exactement le gabarit `backend/app/connectors/_template/` (`manifest.yaml`, `adapter.py`, `README.md`, `tests/test_contract.py`), sans aucune dependance PyPI supplementaire, avec `httpx.AsyncClient` partage, TLS strict (`create_strict_ssl_context()`) et `hmac.compare_digest`.

---

## 2. Invariants Communs & Correctifs Structurants du Coeur OSS

Avant de coder les trois connecteurs, quatre points transversaux ont ete identifies dans le code existant :

1. **Normalisation du parametre `mode` (`test` / `sandbox` vs `live`) :**
   `providers.py` et `payments.py` transmettent `mode` avec les valeurs `"test"` ou `"live"`, alors que `_template/adapter.py` attend `"sandbox"` ou `"live"`. Chaque connecteur DOIT normaliser `mode` via une fonction partagee :
   - `{"test", "sandbox"}` -> environnement Sandbox ;
   - `{"live"}` -> environnement Production ;
   - toute autre valeur -> `ValueError`.
2. **Frontiere `contract_suite.py` (pas de `get_balance` ni `initiate_payout`) :**
   Aucun des trois connecteurs OSS ne doit exposer de methode appelable `get_balance` ou `initiate_payout`.
3. **Header `Content-Security-Policy` dans `main.py` :**
   Le middleware `add_security_headers` ecrase aujourd'hui `response.headers["Content-Security-Policy"]` sur toutes les reponses. Il doit utiliser `response.headers.setdefault("Content-Security-Policy", ...)` afin de laisser la route `/v1/checkout/kkiapay/{token}` poser sa CSP stricte dediee, tout en conservant `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` et `Cache-Control: no-store`.
4. **Norme Doxygen francaise et tests a 100 % :**
   Tout module, classe, fonction et methode public cree en Stage 3 devra comporter un bloc Doxygen complet en francais (`@file`, `@brief`, `@param`, `@return`, `@throws`) et etre couvert par des tests unitaires et de contrat (`pytest` + `respx`).

---

## 3. Evolutions Retro-Compatibles du Coeur (`domain/` & `application/`)

### 3.1 `ProviderManifest` (`backend/app/domain/entities.py`)

Ajout d'un attribut optionnel a la fin de la dataclass `ProviderManifest` :

```python
requires_webhook_verification: bool = False
```

- Valeur par defaut : `False` (100 % retro-compatible).
- Lu dans `parse_manifest_file()` (`backend/app/application/plugin_loader.py`).
- Active a `True` pour `cinetpay` (et recommandable pour `kkiapay`) : dans `webhooks.py`, apres validation cryptographique initiale de l'en-tete webhook par `verify_and_parse_webhook()`, le serveur appelle `await adapter.get_payment_status(creds, cfg.mode, verified_event.provider_reference)` et n'applique la transition en base que sur le statut retourne par l'API officielle du PSP.

### 3.2 `NormalizedWebhookEvent` (`backend/app/domain/entities.py`)

Ajout d'un attribut optionnel :

```python
merchant_reference: str | None = None
```

Permet a `webhooks.py` de retrouver un paiement `kkiapay` lorsque le webhook porte le `transactionId` genere par le widget (ex. `erjEU5P9o`) alors que le paiement initial en base avait ete cree avec la reference interne provisoire (`ps_...`) passee dans `widget_params["data"]` et renvoyee dans `partnerId` ou `stateData`.
Logique de resolution dans `_process_inbound_for_tenant()` :
1. Chercher par `(tenant_id, provider, provider_reference == event.provider_reference)`.
2. Si absent et `event.merchant_reference` non vide : chercher par `(tenant_id, provider, provider_reference == event.merchant_reference)` ; si trouve, mettre a jour `payment.provider_reference` sous verrou `FOR UPDATE` avec le `transactionId` reel du PSP.

### 3.3 Extension Retro-Compatible de `RouterExtensionPort` & Exception `ProviderQuotaExceededError`

#### A. Exception domaine `ProviderQuotaExceededError` (`backend/app/domain/entities.py` ou `initiate_payment.py`)

Pour distinguer proprement un refus de **limite financiere / quota PSP** d'une panne reseau (`CircuitBreaker`) ou d'une erreur client (`ValueError`), **aucune limite numerique n'est codee en dur dans les connecteurs**. Une exception dediee est ajoutee :

```python
class ProviderQuotaExceededError(RuntimeError):
    """@brief Levee lorsqu'un PSP refuse un paiement pour limite, plafond ou quota depasse."""

    def __init__(
        self,
        *,
        provider: str,
        code: str,
        message: str,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.code = code
        self.message = message
```

- **Regle de detection partagee (`backend/app/connectors/_shared.py`) :** helper `is_quota_rejection(*, http_status: int | None, code: str | None, message: str | None) -> bool` :
  - **Exclusions strictes (anti-faux positifs) :** jamais HTTP `401`, jamais `5xx`, jamais timeout/erreur reseau, jamais HTTP `429` nu sans mot-cle financier (evite de confondre un rate-limit API avec un plafond monetaire).
  - **Codes metier explicites autorises (ex. CinetPay Checkout v2) :** `"642"` (`ERROR_AMOUNT_TOO_HIGH`), `"807"` (`DAILY_MAX_NUMBER_TRANSACTION_REACHED`), `"808"` (`DAILY_MAX_AMOUNT_TRANSACTION_REACHED`), `"809"` (`MONTHLY_MAX_AMOUNT_TRANSACTION_REACHED`). *(Le code `"641"` `ERROR_AMOUNT_TOO_LOW` reste une erreur client non-quota.)*
  - **Motifs textuels normalises (ASCII minuscules, sur HTTP `400`/`403`/`422`/`429` ou code metier non-`201`) :** `plafond`, `limite`, `limit exceeded`, `quota`, `threshold`, `seuil`, `maximum amount`, `max_amount`, `amount_exceed`, `daily_limit`, `weekly_limit`, `monthly_limit`, `transaction_limit`, `tier_limit`, `palier`, `kyc_limit`, `depasse`.
  - **Application dans les 3 connecteurs (`create_payment()` uniquement) :**
    - `fedapay/adapter.py` : inspecte le corps JSON d'erreur HTTP (`400`/`403`/`422`/`429`) sur `POST /v1/transactions` et leve `ProviderQuotaExceededError(provider="fedapay", code=..., message=...)` si detecte.
    - `cinetpay/adapter.py` : conserve `code` et `message`/`description` de `POST /v2/payment` (au lieu de les jeter) ; mappe `642`/`807`/`808`/`809` ou mots-cles sur HTTP `200`/`400`/`422` vers `ProviderQuotaExceededError(provider="cinetpay", code=code, message=...)`.
    - `kkiapay/adapter.py` : conserve le point d'extension commun `_shared.is_quota_rejection` (pret si un appel serveur futur rejette pour quota) ; **en v1, `create_payment()` n'effectuant pas d'appel HTTP de creation cote serveur, il reste non bloquant et documente comme tel**.
- **Confirmation non destructive de `test_connection()` :**
  - `fedapay` : `GET /v1/currencies` (lecture seule).
  - `cinetpay` : `POST /v2/payment/check` sur `PS-HEALTHCHECK-PROBE` (lecture seule).
  - `kkiapay` : `POST /api/v1/transactions/status` sur `ps-healthcheck-probe` (lecture seule).
  - **Garantie :** aucune des 3 methodes `test_connection()` ne cree jamais de transaction factice (zero pollution comptable).

#### B. Protocole `ContextualRouterExtensionPort` et propagation des rejets quota

L'interface `RouterExtensionPort` actuelle reste inchangee pour ne casser aucune implementation existante. Les types domaine `RoutingContext` et `RoutingDecision` existent deja ; `finalize_selection` est etendu de facon **100 % retro-compatible** par parametres keyword-only optionnels :

```python
class ContextualRouterExtensionPort(RouterExtensionPort, Protocol):
    """@brief Extension optionnelle supportant le contexte transactionnel, les reservations et le feedback quota."""

    async def select_candidates(
        self,
        candidates: Sequence[PaymentCandidate],
        *,
        context: RoutingContext,
    ) -> RoutingDecision: ...

    async def finalize_selection(
        self,
        reservation_token: str | None,
        *,
        succeeded: bool,
        selected_provider: str | None,
        outcome_reason: str | None = None,
        rejected_providers: Sequence[tuple[str, int, str]] = (),
        tenant_id: uuid.UUID | None = None,
        mode: str | None = None,
        currency: str | None = None,
        succeeded_amount: int | None = None,
    ) -> None: ...
```

*(Note : chaque element de `rejected_providers` suit le triplet `(provider_slug, attempted_amount, error_code)`.)*

**Comportement de `InitiatePaymentUseCase.execute()` et `payments.py` :**
1. Nouveaux parametres deja en place : `tenant_id`, `auto_finalize_success`.
2. Ajout sur `InitiationOutcome` des champs optionnels :
   - `rejected_providers: tuple[tuple[str, int, str], ...] = ()`
   - `outcome_reason: str | None = None`
3. Dans la boucle des candidats de `InitiatePaymentUseCase.execute()` :
   - Intercepter `except ProviderQuotaExceededError as exc:` **avant** `except Exception as exc:`.
   - **Ne pas** appeler `self._circuit_breaker.record_failure(slug)` : un plafond marchand n'est pas une panne API globale du PSP (le `CircuitBreaker` reste dedie aux erreurs reseau/`5xx`).
   - Ajouter `{"provider": slug, "reason": "provider_quota_rejected", "code": exc.code}` dans `history`.
   - Ajouter `(slug, amount, exc.code)` dans `rejected_providers`.
   - **Basculer immediatement** vers le candidat suivant (`kkiapay`, etc.) dans la meme requete HTTP.
4. **Compatibilite appelants existants :** helper interne `_invoke_finalize_selection(...)` inspectant la signature (ou `**kwargs` acceptes) afin que les implementations historiques `finalize_selection(token, *, succeeded, selected_provider)` continuent de fonctionner sans `TypeError`.
5. **Double garantie d'emission (`auto_finalize_success=False` dans `payments.py`) :**
   - Si tous les PSP echouent (ou `auto_finalize_success=True`), le bloc `finally` de `initiate_payment.py` transmet `outcome_reason`, `rejected_providers`, `tenant_id`, `mode`, `currency`, `succeeded_amount`.
   - Dans `payments.py` (`auto_finalize_success=False`), l'appel `finalize_selection(...)` **apres `await db.commit()`** (et sur `IntegrityError` rollback) transmet `outcome.rejected_providers`, `tenant_id=ctx.tenant_id`, `mode=ctx.mode`, `currency=currency_code`, `succeeded_amount=payload.amount`.
6. Dans `InitiationOutcome`, `failover_used` vaut `index > 0 or len(history) > 0` afin que les bascules pre-vol et reactives soient tracees dans `payments.failover_history`.

---

## 4. Contrat Exact des 3 Connecteurs Vague 1

### 4.1 FedaPay (`backend/app/connectors/fedapay/`)

- **Manifest (`manifest.yaml`) :**
  - `slug: fedapay` | `display_name: "FedaPay"` | `region: uemoa`
  - `countries: [BJ, TG, CI, SN, BF, ML, NE, GW]` | `currencies: [XOF]`
  - `methods: [mobile_money, card]`
  - `credentials_schema`: `secret_key` (secret, required), `webhook_secret` (secret, required).
  - `supports_sandbox: true` | `supports_refund: false` | `supports_balance: true` | `supports_payout: false` | `requires_polling_fallback: false` | `requires_webhook_verification: false`.
  - **Note de correction importante :** l'API REST publique FedaPay v1 ne fournit **pas** d'endpoint de remboursement programmatique (`refund` gere uniquement depuis le dashboard marchand). `refund_payment()` retourne `False` explicitement. Le tableau `04-catalogue-psp-afrique.md` devra etre aligne lors de la revision documentaire finale.
- **URLs de base :**
  - Sandbox (`"test"`, `"sandbox"`) : `https://sandbox-api.fedapay.com/v1`
  - Live (`"live"`) : `https://api.fedapay.com/v1`
- **Authentification :** `Authorization: Bearer <secret_key>`, `Accept: application/json`.
- **`test_connection(credentials, mode)` :** `GET /currencies` -> `True` si HTTP `200`, sinon `False` (inclut `401`/`403`/timeout).
- **`create_payment(...)` (2 appels sequentiels) :**
  1. `POST /transactions` avec :
     ```json
     {
       "description": "<description>",
       "amount": 15000,
       "currency": {"iso": "XOF"},
       "callback_url": "<return_url>",
       "customer": {
         "firstname": "<first_name>",
         "lastname": "<last_name>",
         "email": "<email>",
         "phone_number": {"number": "<phone>", "country": "bj"}
       }
     }
     ```
     Les cles absentes dans `customer` ne sont pas envoyees.
     Reponse attendue : enveloppe `{"v1/transaction": {"id": 12345, "reference": "TR-...", "status": "pending"}}`.
     Fallback tolere si un environnement renvoie l'objet plat `{"id": 12345, ...}`.
  2. `POST /transactions/{id}/token` (corps `{}`).
     Reponse attendue : `{"token": "<pay_token>", "url": "https://checkout.fedapay.com/..."}`.
  3. Retour `ProviderPaymentResult` :
     - `provider_reference`: `str(tx_id)` (ex. `"12345"`, requis par `GET /transactions/{id}`).
     - `checkout_url`: `data["url"]` (verifie HTTPS si `mode == "live"`).
     - `status`: `"PENDING"` (via table de mapping).
     - `raw_meta`: `{"reference": tx_ref, "token": pay_token, "mode": normalized_mode}`.
- **`get_payment_status(credentials, mode, provider_reference)` :**
  Valide `provider_reference` (chiffres/alphanum sans `..`), appelle `GET /transactions/{id}`, lit `data["v1/transaction"]["status"]` (ou `data["status"]`) et applique le mapping :
  - `pending` -> `PENDING`
  - `approved`, `transferred` -> `SUCCEEDED`
  - `declined` -> `FAILED`
  - `canceled`, `cancelled`, `expired` -> `EXPIRED`
  - `refunded` -> `REFUNDED`
- **`verify_and_parse_webhook(credentials, headers, raw_body)` :**
  - Header : `X-FEDAPAY-SIGNATURE` (insensible a la casse).
  - Format exact : `t=<unix_timestamp>,s=<hex_hmac_sha256>`.
  - Rejet `ValueError` si `raw_body` vide, `webhook_secret` vide, `t` non entier, `s` absent, ou ecart `abs(now - t) > 300` secondes (anti-replay, desactivable uniquement par parametre interne de test horloge figee).
  - Charge signee : `f"{t}.".encode("ascii") + raw_body`.
  - Comparaison temps constant : `hmac.compare_digest(expected_hex, s.lower())`.
  - Parsing JSON apres validation cryptographique :
    - `event_type = payload.get("name")` (ex. `transaction.approved`, `transaction.declined`, `transaction.canceled`, `transaction.refunded`, `transaction.transferred`).
    - `entity = payload.get("entity")`.
    - `provider_reference = str(entity.get("id"))`.
    - `new_status` mappe depuis `entity.get("status")` ou depuis le suffixe de `event_type`.
    - Si `entity` contient des entiers valides pour `fees` / `amount_transferred`, les propager vers `provider_fee` / `net_amount`.
- **`refund_payment(...)` :** valide la reference et `amount > 0` si fourni, puis retourne `False` (`supports_refund: false`).

### 4.2 CinetPay v2 (`backend/app/connectors/cinetpay/`)

- **Manifest (`manifest.yaml`) :**
  - `slug: cinetpay` | `display_name: "CinetPay"` | `region: uemoa-cemac`
  - `countries: [BJ, CI, SN, TG, BF, ML, GN, CM, CD]` | `currencies: [XOF, XAF, GNF, CDF, USD]`
  - `methods: [mobile_money, card]`
  - `credentials_schema`:
    - `apikey` (secret, required)
    - `site_id` (secret: `false`, required)
    - `secret_key` (secret, required, utilisee pour la signature HMAC-SHA256 `x-token`)
  - `supports_sandbox: true` | `supports_refund: false` | `supports_balance: false` | `supports_payout: false` | `requires_polling_fallback: true` | `requires_webhook_verification: true`.
- **URL de base :** `https://api-checkout.cinetpay.com/v2` (identique en mode test/sandbox et live ; l'isolation repose sur le couple `apikey` / `site_id`).
- **Validation metier specifique :** pour `XOF` et `XAF`, CinetPay exige un montant entier `>= 100` et multiple de `5` (verification explicite avant appel HTTP -> `ValueError`).
- **`test_connection(credentials, mode)` :**
  CinetPay Checkout v2 n'expose pas de route `/health`. Envoyer `POST /payment/check` avec `{"apikey", "site_id", "transaction_id": "PS-HEALTHCHECK-PROBE"}`.
  - Codes indiquant des identifiants valides (`transaction introuvable`) : `"625"`, `"627"`, `"629"`, `"662"` ou `"00"` -> `True` *(a confirmer sur compte sandbox reel lors de la recette)*.
  - Codes d'erreur d'authentification (`"600"`, `"604"`, `"623"`, `"624"`, HTTP `401`/`403`) ou erreur reseau -> `False`.
- **`create_payment(...)` :**
  - Generer `transaction_id` deterministe et sur depuis `idempotency_key` : alphanumérique `[A-Za-z0-9_-]`, max 64 caracteres (ex. hash SHA-256 tronque prefixe `ps_`).
  - `POST /payment` avec :
    ```json
    {
      "apikey": "<apikey>",
      "site_id": "<site_id>",
      "transaction_id": "<tx_id>",
      "amount": 15000,
      "currency": "XOF",
      "description": "<description>",
      "notify_url": "<webhook_url>",
      "return_url": "<return_url>",
      "channels": "ALL",
      "lang": "FR",
      "metadata": "<tx_id>"
    }
    ```
    Mapping `payment_method` : `mobile_money -> "MOBILE_MONEY"`, `card -> "CREDIT_CARD"`, `None -> "ALL"`.
    Ajouter `customer_name`, `customer_surname`, `customer_email`, `customer_phone_number` si fournis.
  - Validation reponse : `data.get("code") == "201"` et presence de `data["data"]["payment_url"]` (URL HTTPS).
  - Retour `ProviderPaymentResult` :
    - `provider_reference`: `tx_id` (cle utilisee par `/payment/check` et `cpm_trans_id`).
    - `checkout_url`: `data["data"]["payment_url"]`.
    - `status`: `"PENDING"`.
    - `raw_meta`: `{"payment_token": data["data"].get("payment_token"), "mode": normalized_mode}`.
- **`get_payment_status(credentials, mode, provider_reference)` :**
  `POST /payment/check` avec `{"apikey", "site_id", "transaction_id": safe_ref}`.
  - Si `data.get("code") != "00"` : lever `RuntimeError` si erreur reseau/auth ou retourner `"PENDING"` uniquement si code d'attente explicite.
  - Mapping `data["data"]["status"]` :
    - `ACCEPTED` -> `SUCCEEDED`
    - `REFUSED` -> `FAILED`
    - `EXPIRED`, `CANCELLED`, `CANCELED` -> `EXPIRED`
    - `PENDING`, `WAITING_FOR_CUSTOMER`, `WAITING_CUSTOMER_TO_VALIDATE` -> `PENDING`
- **Formule exacte du header webhook `x-token` (Defense in Depth) :**
  La documentation publique `docs.cinetpay.com` indique que `x-token` est un **HMAC-SHA256** calcule avec `secret_key`, **sans publier une spec figee unique** entre versions SDK (certains SDK concatenent 16 champs ordonnes `cpm_*`, d'autres `implode('', $_POST)`). CinetPay impose donc une double verification serveur-a-serveur via `POST /v2/payment/check`.
  Regle d'implementation PaySwitch :
  1. Accepter `raw_body` en `application/x-www-form-urlencoded` (format natif des IPN CinetPay via `parse_qsl(..., keep_blank_values=True)` sans `.strip()` des valeurs) ou JSON.
  2. Exiger la presence de `secret_key` et de l'en-tete `x-token` (insensible a la casse).
  3. Construire la chaine canonique des 16 champs CinetPay v2 dans l'ordre officiel :
     `cpm_site_id`, `cpm_trans_id`, `cpm_trans_date`, `cpm_amount`, `cpm_currency`, `signature`, `payment_method`, `cel_phone_num`, `cpm_phone_prefixe`, `cpm_language`, `cpm_version`, `cpm_payment_config`, `cpm_page_action`, `cpm_custom`, `cpm_designation`, `cpm_error_message`.
     *(En mode JSON ou si des champs differents sont presents, fallback de calcul sur `raw_body` uniquement si la cle `cpm_site_id` est absente ; en presence de `cpm_site_id`, la chaine des 16 champs est stricte et `cpm_site_id` doit correspondre exactement a `credentials["site_id"]` en temps constant.)*
  4. Calculer `hmac.new(secret_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()` et comparer en temps constant (`hmac.compare_digest`). Tout ecart leve `ValueError`.
  5. **Garde-fou zero-trust :** `verify_and_parse_webhook` retourne `event_type="payment.notification_received"` et `new_status="PENDING"` (jamais `"SUCCEEDED"` sur la seule foi du POST). Comme `requires_webhook_verification: true` dans `manifest.yaml`, `webhooks.py` appelle **obligatoirement** `await adapter.get_payment_status(...)` (`POST /v2/payment/check`) avant toute transition d'etat et emission Outbox.
  6. **Note de compatibilite `contract_suite.py` :** puisque `x-token` est verifie sur les champs concaténes bruts non strippes, l'ajout d'un octet espace `b" "` a la fin de `raw_body` modifie le dernier champ et provoque bien le rejet `ValueError` attendu par le test S-03.
- **`refund_payment(...)` :** retourne `False` (`supports_refund: false`).

### 4.3 KKiaPay (`backend/app/connectors/kkiapay/`)

- **Manifest (`manifest.yaml`) :**
  - `slug: kkiapay` | `display_name: "KKiaPay"` | `region: uemoa`
  - `countries: [BJ, TG, CI, SN]` | `currencies: [XOF]`
  - `methods: [mobile_money, card]`
  - `credentials_schema`:
    - `public_key` (secret: `false`, required -> **seule cle exposee dans le Checkout HTML**)
    - `private_key` (secret: `true`, required -> serveur uniquement)
    - `secret_key` (secret: `true`, required -> serveur uniquement)
    - `webhook_secret` (secret: `true`, required -> comparaison temps constant avec `x-kkiapay-secret`)
  - `supports_sandbox: true` | `supports_refund: true` | `supports_balance: false` | `supports_payout: false` | `requires_polling_fallback: false` | `requires_webhook_verification: true`.
- **URLs de base :**
  - Sandbox (`"test"`, `"sandbox"`) : `https://api-sandbox.kkiapay.me`
  - Live (`"live"`) : `https://api.kkiapay.me`
- **En-tetes serveur :** `Content-Type: application/json`, `x-api-key: <public_key>`, `x-private-key: <private_key>`, `x-secret-key: <secret_key>`.
- **`test_connection(credentials, mode)` :**
  `POST /api/v1/transactions/status` avec `{"transactionId": "ps-healthcheck-probe"}`.
  - HTTP `401` ou `403` ou erreur reseau/ValueError -> `False`.
  - HTTP `200`, `400` ou `404` (cles acceptees mais transaction probe inexistante) -> `True` *(a confirmer en sandbox reel lors de la recette)*.
- **`create_payment(...)` :**
  KKiaPay n'expose pas de session Checkout creee par REST cote serveur : l'encaissement passe par le widget JS (`cdn.kkiapay.me/k.js`).
  1. Generer une reference interne unique et sure `partner_ref` (ex. `kk_<24 hex SHA-256 de idempotency_key>`).
  2. Construire `widget_params` (**sans jamais inclure `private_key`, `secret_key` ni `webhook_secret`**) :
     ```python
     widget_params = {
         "amount": amount,
         "key": credentials["public_key"].strip(),
         "sandbox": normalized_mode == "sandbox",
         "callback": return_url,
         "data": partner_ref,
         "name": f"{customer.get('first_name', '')} {customer.get('last_name', '')}".strip(),
         "email": customer.get("email", ""),
         "phone": customer.get("phone", ""),
     }
     ```
  3. Generer un jeton HMAC-SHA256 compact via la fonction injectee `checkout_url_builder` (branchee par `container.py` avec `settings.app_base_url` et `settings.admin_session_secret`) produisant :
     `checkout_url = f"{base_url}/v1/checkout/kkiapay/{signed_token}"`.
     *(En test unitaire direct sans `checkout_url_builder`, accepter `checkout_base_url` + `checkout_signing_secret` en `deps`, ou retourner `checkout_url=None` si explicitement non configure.)*
  4. Retour `ProviderPaymentResult` :
     - `provider_reference`: `partner_ref`
     - `checkout_url`: URL `/v1/checkout/kkiapay/{signed_token}`
     - `status`: `"PENDING"`
     - `raw_meta`: `{"widget_params": widget_params, "mode": normalized_mode}`
- **`get_payment_status(credentials, mode, provider_reference)` :**
  `POST /api/v1/transactions/status` avec `{"transactionId": safe_ref}`.
  Mapping :
  - `SUCCESS`, `SUCCEEDED`, `COMPLETED` -> `SUCCEEDED`
  - `FAILED`, `ERROR` -> `FAILED`
  - `PENDING`, `IN_PROGRESS` -> `PENDING`
  - `REVERTED`, `REFUNDED` -> `REFUNDED`
- **`verify_and_parse_webhook(credentials, headers, raw_body)` :**
  - Header : `x-kkiapay-secret` (insensible a la casse).
  - Comparaison en temps constant (`hmac.compare_digest`) entre `x-kkiapay-secret` et `credentials["webhook_secret"]`. Rejet `ValueError` si absent ou different.
  - **Note protocole KKiaPay :** KKiaPay transmet un secret statique partage (et non un HMAC sur `raw_body`). Par consequent :
    - `requires_webhook_verification: true` est **obligatoire** (`webhooks.py` confirme systematiquement le statut via `POST /api/v1/transactions/status`) ;
    - dans `contract_suite.py`, ajouter le parametre optionnel `expect_raw_body_hmac: bool = True` (passe a `False` uniquement pour `kkiapay`, en verifiant en contrepartie le rejet d'un `x-kkiapay-secret` manquant/forge et l'appel obligatoire a `/transactions/status`).
  - Parsing JSON :
    - `transactionId` -> `provider_reference`
    - `partnerId` ou `stateData` (chaine ou dict contenant `partner_ref`) -> `merchant_reference`
    - `event`: `transaction.success` / `isPaymentSucces == True` -> `SUCCEEDED` ; `transaction.failed` / `isPaymentSucces == False` -> `FAILED`
    - `fees` (entier optionnel) -> `provider_fee` ; `amount - fees` si les deux sont entiers -> `net_amount`.
- **`refund_payment(credentials, mode, provider_reference, amount=None)` :**
  Valide `provider_reference` et `amount > 0` si fourni, appelle `POST /api/v1/transactions/revert` avec `{"transactionId": safe_ref}` (KKiaPay v1 revert est total ; documenter que le montant partiel est ignore ou refuse si `amount` differre). Retourne `True` si HTTP `< 400` et reponse JSON truthy (`status is True` ou `status in {"REVERTED", "REFUNDED", "SUCCESS"}`), sinon `False`.

---

## 5. Specification de la Mini-Page Checkout Hebergee KKiaPay

### 5.1 Primitive de jeton signe (`backend/app/infrastructure/security/checkout_token.py`)

Reutilise le meme schema HMAC-SHA256 base64url + `hmac.compare_digest` que `session.py`, avec un domaine cryptographique distinct (`ps_ck_`) pour empecher toute confusion entre un jeton de checkout et un jeton de session Admin (`ps_sess_`).

- **Format :** `ps_ck_<b64url(json)>.<b64url(hmac_sha256)>`
- **Secret :** `settings.admin_session_secret` (cle d'au moins 32 octets deja validee par `Settings`).
- **TTL par defaut :** `900` secondes (15 minutes, plafond strict `1800` secondes).
- **Contenu minimal (zero secret prive, zero PII en URL) :**
  ```json
  {
    "v": 1,
    "tid": "<tenant_uuid>",
    "pid": "<partner_ref>",
    "amt": 15000,
    "cur": "XOF",
    "sbx": true,
    "ret": "https://merchant.example.com/return",
    "can": "https://merchant.example.com/cancel",
    "exp": 1767000900
  }
  ```
  - **Interdit dans le token et le HTML :** `private_key`, `secret_key`, `webhook_secret`, `email`, `phone`, `name`.
  - Validation `validate_redirect_url(ret, require_https=strict_https)` et `can` (si present) **a la generation ET a la lecture**.

### 5.2 Endpoints (`backend/app/infrastructure/http/v1/checkout.py`)

1. **`GET /v1/checkout/kkiapay/{token}`**
   - Verifie signature HMAC-SHA256 (temps constant), prefixe `ps_ck_`, expiration `exp`, format UUID/ref. Sinon HTTP `404` / `400` generique (sans fuite de cause interne).
   - Charge `Payment` en base `(tenant_id == claims.tid, provider == "kkiapay", provider_reference == claims.pid)` et `ProviderConfig` actif du meme `(tenant_id, provider, mode)`.
   - Verifie que `payment.status == "PENDING"` (sinon affiche une page neutre "Paiement deja traite ou expire" avec lien de retour valide).
   - Dechiffre les credentials cote serveur uniquement pour lire `creds["public_key"]`. Les champs `private_key`, `secret_key`, `webhook_secret` ne sont jamais passes au template HTML.
   - Genere un nonce cryptographique aleatoire par requete (`secrets.token_urlsafe(16)`).
   - Rend un HTML minimal ultra-leger (< 4 Ko, pense 3G/320px), **100 % echappe** (`html.escape(..., quote=True)` pour attributs/texte) et JSON neutralise pour `<script nonce="...">` (`replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")`).
   - En-tetes HTTP obligatoires :
     - `Content-Type: text/html; charset=utf-8`
     - `Content-Security-Policy: default-src 'none'; script-src 'nonce-<nonce>' https://cdn.kkiapay.me; connect-src https://api.kkiapay.me https://api-sandbox.kkiapay.me https://cdn.kkiapay.me; frame-src https://*.kkiapay.me; img-src 'self' https://cdn.kkiapay.me https://*.kkiapay.me data:; style-src 'nonce-<nonce>'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
     - `X-Content-Type-Options: nosniff`
     - `X-Frame-Options: DENY`
     - `Referrer-Policy: no-referrer`
     - `Cache-Control: no-store`
     *(A verifier en recette navigateur reelle sur `cdn.kkiapay.me/k.js` que le widget ne necessite pas `'unsafe-inline'` sur un style dynamique ; sinon documenter et borner strictement sans jamais autoriser `*` ni `'unsafe-eval'`.)*
   - Charge `<script src="https://cdn.kkiapay.me/k.js" nonce="<nonce>"></script>` et lance `openKkiapayWidget(...)` au clic sur le bouton "Payer" (avec repli lisible si JavaScript ou le CDN echoue).
   - Sur `addSuccessListener`, redirige vers le `return_url` valide apres avoir declenche un `POST /v1/checkout/kkiapay/{token}/confirm` (sans jamais marquer la transaction `SUCCEEDED` depuis le navigateur seul).
2. **`POST /v1/checkout/kkiapay/{token}/confirm`**
   - Protege par verification du token HMAC `ps_ck_` + rate-limit IP (`container.rate_limiter`).
   - Corps JSON minimal : `{"transaction_id": "<tx_id>"}` (valide par `_PROVIDER_REF_RE`).
   - Appelle cote serveur `POST /api/v1/transactions/status` avec `private_key`/`secret_key` du tenant.
   - Verifie concordance du statut (`SUCCESS`), de la devise, du montant (`remote_amount == payment.amount`) et de `partnerId`/`stateData` si present.
   - Sous verrou `FOR UPDATE`, met a jour `payment.provider_reference = transaction_id` et transite via `transition_payment_status` + Outbox `WebhookDelivery`.

---

## 6. Verification de Compatibilite & Plan de Decoupage Stage 2 / Stage 3

### Stage 2 (BDD/TDD) : Scenarios Gherkin + Tests RED
1. `backend/tests/bdd/psp_vague1_and_checkout.feature` : scenarios Given/When/Then pour `fedapay`, `cinetpay`, `kkiapay`, checkout signe, rejection token expire/altere, `x-token` invalide, `requires_webhook_verification`, et `ContextualRouterExtensionPort`.
2. `backend/app/connectors/fedapay/tests/test_contract.py` (RED) : 2 appels `create_payment`, `X-FEDAPAY-SIGNATURE` valide/expire/altere 1 octet, mapping statuts, `refund_payment == False`, normalisation `mode="test"`.
3. `backend/app/connectors/cinetpay/tests/test_contract.py` (RED) : multiples de 5 XOF, `code=="201"`, `x-token` form-urlencoded 16 champs, rejet `cpm_site_id` different, appel obligatoire `/v2/payment/check` via `webhooks.py`.
4. `backend/app/connectors/kkiapay/tests/test_contract.py` (RED) : `checkout_url` vers `/v1/checkout/kkiapay/ps_ck_...`, `raw_meta["widget_params"]` sans cle privee, `x-kkiapay-secret` temps constant, `revert`.
5. `backend/tests/test_kkiapay_checkout_security.py` (RED) : CSP stricte avec nonce, absence de `private_key`/`secret_key`/`webhook_secret` dans le HTML et le token, echappement XSS, `return_url` HTTPS en prod, rejet token expire/altéré, confirmation serveur `/confirm` avec controle montant.
6. `backend/tests/test_contextual_router_extension.py` (RED) : retro-compatibilite de `RouterExtensionPort`, prise en compte de `preflight_history` et `failover_used`, liberation `finalize_selection` sur echec PSP.

### Stage 3 (Implementation Backend) : Code Minimal GREEN (Doxygen Francais)
1. **Lot A1 (Coeur retro-compatible) :** `entities.py` (`requires_webhook_verification`, `merchant_reference`, `RoutingContext`, `RoutingDecision`), `ports.py` (`ContextualRouterExtensionPort`), `plugin_loader.py`, `initiate_payment.py`, `webhooks.py`, `main.py` (`setdefault` CSP).
2. **Lot A2 (Connecteurs Vague 1) :** `connectors/fedapay/`, `connectors/cinetpay/`, `connectors/kkiapay/` (`manifest.yaml`, `adapter.py`, `README.md`), mise a jour `contract_suite.py` (`expect_raw_body_hmac=True` par defaut).
3. **Lot A3 (Checkout KKiaPay) :** `security/checkout_token.py`, `http/v1/checkout.py`, injection `checkout_url_builder` dans `container.py` et enregistrement router dans `main.py`.
4. **Lot A4 (Alignement documentaire) :** mise a jour `04-catalogue-psp-afrique.md` (ligne FedaPay `Refund API: Non`, precision `x-token` CinetPay).

---

## 7. Evolution PR #14 : Detection & Bascule Reactive sur Quotas PSP (Zero Limite en Dur)

### 7.1 Decoupage Atomique : Stage 2 (BDD/TDD RED)
1. **`backend/tests/bdd/psp_reactive_quota_failover.feature` :** scenarios Given/When/Then couvrant :
   - refus FedaPay HTTP 422/400 "plafond hebdomadaire depasse" -> `ProviderQuotaExceededError` -> bascule transparente KKiaPay sans incrementer le `CircuitBreaker` ;
   - refus CinetPay code `642`/`807`/`808`/`809` -> `ProviderQuotaExceededError` -> bascule ;
   - exclusions anti-faux positifs : HTTP `401`, `500`, `429` nu sans mot-cle financier, CinetPay `641` (`ERROR_AMOUNT_TOO_LOW`) ne levent **pas** `ProviderQuotaExceededError` ;
   - propagation `rejected_providers` et `outcome_reason` dans `InitiationOutcome` et `finalize_selection` (mode `auto_finalize_success=True` et mode `payments.py` `auto_finalize_success=False`) ;
   - retro-compatibilite d'une extension de routage qui n'accepte que `(reservation_token, succeeded, selected_provider)` ;
   - non-destructivite de `test_connection()` sur les 3 connecteurs (aucun `POST /v1/transactions` ni `POST /v2/payment`).
2. **`backend/tests/test_provider_quota_reactive_failover.py` (RED) :** tests unitaires `respx` + `InitiatePaymentUseCase` + `payments.py` (`IntegrityError` inclus).
3. **Extension des `test_contract.py` FedaPay & CinetPay (RED) :** cas HTTP 400/422 limite et codes CinetPay `642`/`808`/`809` vs `641`/`600`.

### 7.2 Decoupage Atomique : Stage 3 (Backend GREEN, Doxygen Francais Complet)
1. **Lot A5 (`entities.py`, `ports.py`) :** ajout `ProviderQuotaExceededError` (ou export depuis `entities.py` et re-export dans `initiate_payment.py`) + parametres keyword-only optionnels sur `ContextualRouterExtensionPort.finalize_selection`.
2. **Lot A6 (`connectors/_shared.py`, `connectors/fedapay/adapter.py`, `connectors/cinetpay/adapter.py`) :** helper pur `is_quota_rejection` (zero plafond numerique en dur) + levee de `ProviderQuotaExceededError` en conservant le code/message PSP sans fuite de secret. *(Confirmation : aucun `POST` de creation de paiement dans `test_connection()`.)*
3. **Lot A7 (`application/initiate_payment.py`, `infrastructure/http/v1/payments.py`) :**
   - `except ProviderQuotaExceededError` avant `except Exception` (ne declenche pas `circuit_breaker.record_failure`) ;
   - enregistrement `{"provider": slug, "reason": "provider_quota_rejected", "code": exc.code}` dans `history` et `(slug, amount, exc.code)` dans `rejected_providers` ;
   - propagation dans `InitiationOutcome` et helper `_invoke_finalize_selection` retro-compatible en `finally` et apres `db.commit()` / rollback `IntegrityError`.

### 7.3 Points de Controle Stage 4 (Red-Team & Qualification)
- Verifier qu'aucun chiffre plafond (`5000`, `100000`, `1000000`, etc.) n'apparait dans `connectors/*/adapter.py` ni `_shared.py` (hormis le multiple de 5 / min 100 XOF technique de CinetPay deja valide).
- Verifier qu'une erreur `401` / `500` / `429` nu ne provoque jamais `ProviderQuotaExceededError`.
- Verifier qu'aucune donnee sensible (cle API, secret, PII acheteur) n'est recopiee dans `exc.message` ni `failover_history`.
- Verifier `pytest`, `ruff`, `mypy`, `vouh-surgeon --security` et absence de fuite interne.
