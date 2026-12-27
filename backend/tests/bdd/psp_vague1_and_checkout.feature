# language: fr
Fonctionnalité: Connecteurs PSP Vague 1 (FedaPay, CinetPay, KKiaPay), Checkout hébergé et Routage contextuel
  En tant qu'intégrateur ou mainteneur de la plateforme PaySwitch
  Je veux valider par des scénarios comportementaux stricts les trois connecteurs OSS Vague 1,
  le checkout hébergé signé KKiaPay et l'extension de routage contextuelle
  Afin de garantir la conformité protocolaire, la sécurité cryptographique et la rétro-compatibilité du cœur.

  Scénario: FedaPay crée un paiement en deux appels séquentiels et normalise le mode test
    Étant donné le connecteur "fedapay" découvert avec "supports_refund: false" et "requires_webhook_verification: false"
    Quand "create_payment" est appelé en mode "test" pour 15000 "XOF" au "BJ"
    Alors le connecteur normalise "test" vers l'environnement sandbox "https://sandbox-api.fedapay.com/v1"
    Et il exécute "POST /v1/transactions" puis "POST /v1/transactions/{id}/token"
    Et il retourne un "ProviderPaymentResult" avec "provider_reference" égal à l'identifiant numérique sous forme de chaîne et "checkout_url" valide

  Scénario: FedaPay vérifie la signature X-FEDAPAY-SIGNATURE en temps constant avec fenêtre anti-replay de 300s
    Étant donné un webhook FedaPay brut "raw_body" et un secret "webhook_secret"
    Quand "verify_and_parse_webhook" reçoit "X-FEDAPAY-SIGNATURE: t=<ts>,s=<hex>" valide sur "f'{ts}.' + raw_body" avec un horodatage à moins de 300 secondes
    Alors l'événement normalisé retourne "provider_reference", le statut mappé et les frais éventuels
    Mais quand la signature est forgée, qu'un octet est altéré dans "raw_body" ou que l'horodatage dépasse 300 secondes
    Alors le connecteur lève une exception "ValueError"

  Scénario: FedaPay refuse le remboursement programmatique absent de l'API v1
    Étant donné un paiement FedaPay existant
    Quand "refund_payment" est appelé avec une référence valide
    Alors "manifest.supports_refund" vaut "False"
    Et "refund_payment" retourne "False" sans appeler d'endpoint distant inexistant

  Scénario: CinetPay rejette tout montant XOF ou XAF inférieur à 100 ou non multiple de 5
    Étant donné le connecteur "cinetpay" supportant "XOF" et "XAF"
    Quand "create_payment" est appelé en "XOF" avec un montant de 50 ou de 102
    Alors le connecteur lève une exception "ValueError" avant tout appel réseau HTTP

  Scénario: CinetPay crée un paiement v2, sonde les identifiants et vérifie x-token sur 16 champs canoniques
    Étant donné un compte CinetPay v2 configuré avec "apikey", "site_id" et "secret_key"
    Quand "test_connection" reçoit le code "625" ou "627" de "/v2/payment/check"
    Alors il retourne "True", tandis que le code "623" ou HTTP 401 retourne "False"
    Et quand "create_payment" reçoit "code == '201'" de "POST /v2/payment"
    Alors il retourne une URL HTTPS "payment_url" et la référence "transaction_id"
    Et quand "verify_and_parse_webhook" reçoit un corps "form-urlencoded" signé par "x-token" HMAC-SHA256 sur les 16 champs canoniques
    Alors il retourne "new_status == 'PENDING'" sans jamais marquer "SUCCEEDED" sur la seule foi du POST
    Mais quand "cpm_site_id" diffère de "site_id" ou qu'un octet est ajouté à "raw_body"
    Alors le connecteur lève une exception "ValueError"

  Scénario: CinetPay impose la vérification serveur-à-serveur via /v2/payment/check dans webhooks.py
    Étant donné le connecteur "cinetpay" configuré avec "requires_webhook_verification: true" et un paiement "PENDING" en base
    Quand un webhook entrant valide arrive sur "POST /v1/webhooks/inbound/cinetpay/{tenant_id}"
    Alors "webhooks.py" appelle obligatoirement "adapter.get_payment_status" vers "/v2/payment/check"
    Et la transition vers "SUCCEEDED" et l'émission Outbox ne s'appliquent que sur le statut retourné par l'API officielle CinetPay

  Scénario: KKiaPay génère une URL de checkout hébergée signée sans aucune clé privée dans widget_params
    Étant donné le connecteur "kkiapay" configuré avec "public_key", "private_key", "secret_key" et "webhook_secret"
    Quand "create_payment" est appelé pour 15000 "XOF"
    Alors "checkout_url" pointe vers "/v1/checkout/kkiapay/ps_ck_..."
    Et "raw_meta['widget_params']" contient uniquement "public_key" et ne divulgue jamais "private_key", "secret_key" ni "webhook_secret"

  Scénario: KKiaPay valide x-kkiapay-secret, résout merchant_reference et exécute le remboursement revert
    Étant donné un paiement KKiaPay en base indexé par sa référence interne "partner_ref"
    Quand un webhook entrant portant "x-kkiapay-secret" valide, "transactionId" et "partnerId" ou "stateData" est reçu
    Alors "verify_and_parse_webhook" renseigne "merchant_reference" et "webhooks.py" vérifie le statut via "/api/v1/transactions/status" avant de mettre à jour "provider_reference"
    Et lorsque "refund_payment" est appelé sur une transaction KKiaPay
    Alors le connecteur appelle "POST /api/v1/transactions/revert" et retourne "True" en cas de succès ou "False" en cas d'échec

  Scénario: La mini-page Checkout KKiaPay protège les secrets, bloque XSS/CSP et confirme le montant côté serveur
    Étant donné un jeton signé "ps_ck_..." et une route "GET /v1/checkout/kkiapay/{token}"
    Quand un jeton expiré, altéré d'un caractère ou préfixé "ps_sess_" est soumis
    Alors le serveur rejette le jeton sans fuite d'information interne
    Et quand un jeton valide est rendu en HTML
    Alors la réponse inclut une politique "Content-Security-Policy" à "nonce-" autorisant "cdn.kkiapay.me" sans "'unsafe-eval'", échappe tout vecteur XSS et n'expose aucune clé secrète
    Et quand "POST /v1/checkout/kkiapay/{token}/confirm" est appelé
    Alors le serveur contrôle le statut "SUCCESS", la devise et le montant exact auprès de KKiaPay avant de confirmer la transaction

  Scénario: L'extension de routage contextuelle reste rétro-compatible et libère ses réservations sur échec
    Étant donné "InitiatePaymentUseCase" utilisant soit un "RouterExtensionPort" classique soit un "ContextualRouterExtensionPort"
    Quand un routeur classique sans "select_candidates" est injecté
    Alors l'orchestration exécute "rank_candidates" à l'identique sans régression
    Et quand un "ContextualRouterExtensionPort" retourne un "RoutingDecision" avec "preflight_history" et "reservation_token"
    Alors "InitiationOutcome" propage "preflight_history" et force "failover_used" à "True"
    Et si tous les prestataires échouent, "finalize_selection(token, succeeded=False, selected_provider=None)" est appelé pour libérer la réservation
