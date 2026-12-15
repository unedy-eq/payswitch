# language: fr
Fonctionnalité: Noyau Open-Core PaySwitch et contrats des connecteurs PSP V1
  En tant que mainteneur ou contributeur Open Source de PaySwitch
  Je veux vérifier par des scénarios comportementaux stricts l'auto-découverte des connecteurs,
  le contrat statique et runtime, la sécurité des webhooks S-03, la frontière Open-Core,
  la résilience Circuit Breaker et l'idempotence S-02
  Afin de garantir que chaque connecteur PSP respecte les invariants de production.

  Scénario: Découverte automatique Plugin-per-Folder d'un connecteur valide
    Étant donné un répertoire de connecteurs contenant un dossier "sample_psp" avec "manifest.yaml" et "adapter.py" exposant "create_adapter"
    Quand le registre exécute "ProviderRegistry.discover_from_directory" sur ce répertoire
    Alors le connecteur "sample_psp" est enregistré automatiquement dans le registre
    Et son manifest est exposé dans le catalogue sans modification du code du moteur

  Scénario: Exclusion stricte des dossiers préfixés par underscore lors de la découverte
    Étant donné le répertoire "backend/app/connectors" contenant le gabarit "_template" avec "manifest.yaml" et "adapter.py"
    Quand le registre exécute "ProviderRegistry.discover_from_directory" sur ce répertoire
    Alors aucun connecteur nommé "_template" ou "template" n'est enregistré dans le registre

  Scénario: Validation statique et runtime complète d'un connecteur OSS conforme
    Étant donné un connecteur OSS chargé depuis "manifest.yaml" et "adapter.py" avec ses endpoints HTTP simulés sous respx
    Quand la suite de contrat exécute "assert_provider_contract" et "assert_provider_runtime_contract"
    Alors les métadonnées du manifest sont normalisées et non vides
    Et "test_connection" valide les clés API auprès du PSP et retourne "True"
    Et "create_payment" retourne un "ProviderPaymentResult" contenant une référence non vide et un statut normalisé
    Et "get_payment_status" retourne un statut normalisé valide
    Et "verify_and_parse_webhook" normalise un événement webhook signé légitime
    Et "refund_payment" retourne un booléen conforme au résultat attendu

  Scénario: Rejet d'une connexion API invalide côté connecteur
    Étant donné un connecteur OSS dont l'endpoint de vérification retourne HTTP 401
    Quand "test_connection" est appelé en mode "sandbox"
    Alors le connecteur retourne "False" sans lever d'exception non gérée

  Scénario: Sécurité webhooks S-03 sur raw_body brut et rejet des signatures invalides
    Étant donné un connecteur OSS configuré avec un secret webhook et un payload JSON brut "raw_body"
    Quand "verify_and_parse_webhook" reçoit une signature HMAC-SHA256 valide calculée sur "raw_body"
    Alors le connecteur retourne un "NormalizedWebhookEvent" contenant la référence et le nouveau statut normalisé
    Mais quand "verify_and_parse_webhook" reçoit une signature forgée
    Alors le connecteur lève une exception "ValueError"
    Et quand "verify_and_parse_webhook" reçoit la signature initiale avec un "raw_body" altéré d'un seul octet
    Alors le connecteur lève une exception "ValueError" prouvant la vérification sur les octets bruts

  Scénario: Respect de la frontière Open-Core sans exposition de get_balance
    Étant donné un connecteur OSS soumis à la validation de contrat
    Quand "assert_provider_contract" inspecte l'instance du connecteur
    Alors le connecteur ne possède aucune méthode appelable "get_balance"
    Et toute tentative d'exposer "get_balance" dans un connecteur OSS fait échouer la suite de contrat

  Scénario: Bascule Circuit Breaker en moins de 10 ms lors d'une panne PSP primaire
    Étant donné un prestataire primaire ayant atteint son seuil d'échecs consécutifs
    Quand son circuit passe à l'état "OPEN"
    Alors l'orchestrateur décide la bascule vers le prestataire secondaire en moins de 10 ms
    Et aucun appel réseau supplémentaire n'est envoyé au prestataire primaire pendant la fenêtre d'ouverture

  Scénario: Idempotence stricte S-02 et protection des transitions d'états terminaux
    Étant donné un marchand authentifié créant un paiement avec un en-tête "Idempotency-Key" unique
    Quand le marchand soumet à nouveau la même "Idempotency-Key" avec un montant différent
    Alors l'API rejette la requête avec le code HTTP 409 Conflict
    Et une transaction déjà dans un état terminal "SUCCEEDED" ignore toute transition ultérieure vers "FAILED"

  Scénario: Listing paginé et filtré des paiements administrateur
    Étant donné un marchand authentifié possédant plusieurs paiements de statuts, prestataires, pays, devises et modes distincts
    Quand le marchand appelle "GET /v1/admin/payments" avec les filtres "status", "provider", "country", "currency", "mode" et la pagination "limit" et "offset"
    Alors l'API répond avec le code HTTP 200 et l'enveloppe "{items, total, limit, offset}"
    Et les paiements retournés sont triés par "created_at" décroissant et respectent tous les filtres demandés
    Et le paramètre "limit" hors de l'intervalle 1 à 100 ou un "offset" négatif est rejeté avec HTTP 422

  Scénario: Listing paginé et filtré des livraisons webhooks administrateur sans fuite de secrets
    Étant donné un marchand authentifié possédant plusieurs livraisons webhooks de statuts, types d'événements et paiements distincts
    Quand le marchand appelle "GET /v1/admin/webhooks" avec les filtres "status", "event_type", "payment_id" et la pagination "limit" et "offset"
    Alors l'API répond avec le code HTTP 200 et l'enveloppe "{items, total, limit, offset}"
    Et les livraisons retournées sont triées par "created_at" décroissant et correspondent exactement aux filtres demandés
    Et la réponse n'expose jamais de secret webhook ni de clé API ou prestataire en clair

  Scénario: Isolation stricte multi-tenant S-01 contre les attaques IDOR cross-tenant
    Étant donné un Tenant A possédant un paiement "SUCCEEDED" et une livraison webhook "DEAD_LETTER" ainsi qu'un Tenant B authentifié distinct
    Quand le Tenant B tente "GET /v1/payments/{id_A}", "POST /v1/payments/{id_A}/refund" et "POST /v1/admin/webhooks/{delivery_A}/replay"
    Alors l'API rejette chaque tentative avec le code HTTP 404 sans modifier les ressources du Tenant A
    Et lorsque le Tenant B appelle "GET /v1/admin/payments" et "GET /v1/admin/webhooks"
    Alors aucune donnée appartenant au Tenant A n'apparaît dans les listes retournées

  Scénario: Résistance S-02 à 10 requêtes concurrentes avec la même Idempotency-Key
    Étant donné un marchand authentifié disposant d'un prestataire actif
    Quand 10 requêtes simultanées "POST /v1/payments" sont envoyées avec la même "Idempotency-Key" et les mêmes paramètres
    Alors toutes les requêtes aboutissent sans erreur HTTP 500 et retournent le même identifiant de paiement
    Et exactement 1 seule ligne est persistée en table "payments" pour cette clé d'idempotence
    Et un appel ultérieur avec la même "Idempotency-Key" et un montant différent est rejeté avec HTTP 409 Conflict

  Scénario: Réordonnancement atomique du routage PSP et traçabilité AuditLog S-08
    Étant donné un marchand authentifié possédant les prestataires "fedapay" en priorité 1 et "wave" en priorité 2 en mode "live"
    Quand le marchand appelle "PATCH /v1/admin/routing/order" avec "wave" en priorité 1 et "fedapay" en priorité 2
    Alors l'API répond avec le code HTTP 200 et retourne les items triés "wave" (1) puis "fedapay" (2) pour le mode "live"
    Et les priorités sont mises à jour de manière atomique en table "provider_configs"
    Et une entrée immuable "routing.order.updated" est enregistrée dans "audit_logs" pour ce tenant

  Scénario: Rejet des doublons, listes vides et tentatives cross-tenant sur PATCH /v1/admin/routing/order
    Étant donné un Tenant A authentifié et un prestataire "cinetpay" configuré uniquement pour un Tenant B
    Quand le Tenant A soumet une liste de priorités vide ou contenant un prestataire en doublon
    Alors l'API rejette la requête avec HTTP 400 ou HTTP 422 sans modifier la configuration existante
    Et quand le Tenant A tente de réordonner un prestataire inconnu ou le prestataire "cinetpay" du Tenant B
    Alors l'API rejette la requête avec HTTP 404 sans aucun effet de bord

  Scénario: Hachage sécurisé scrypt et cycle de vie d'une session Admin Dashboard HMAC-SHA256
    Étant donné un mot de passe administrateur et un secret de session serveur "ADMIN_SESSION_SECRET"
    Quand le système hache le mot de passe avec "scrypt" deux fois de suite
    Alors les deux empreintes produites utilisent des sels distincts, valident le mot de passe exact et rejettent un mot de passe erroné
    Et quand un jeton de session "ps_sess_..." est signé en HMAC-SHA256
    Alors la vérification accepte le jeton intègre et rejette tout jeton altéré d'un caractère ou expiré

  Scénario: Échange de clé API contre une session Admin et accès aux routes protégées
    Étant donné un marchand authentifié disposant d'une clé Bearer "ps_live_..."
    Quand le marchand appelle "POST /v1/admin/auth/session" avec cette clé API
    Alors l'API retourne HTTP 200 avec un "access_token" préfixé "ps_sess_", "token_type" égal à "bearer", "expires_in", "tenant_id" et "mode"
    Et les appels ultérieurs à "GET /v1/admin/auth/me" et "GET /v1/admin/payments" avec "Bearer <access_token>" retournent HTTP 200
    Mais tout appel avec un jeton "ps_sess_..." altéré est rejeté avec HTTP 401

  Scénario: Cloisonnement M-01 d'une clé ps_test_ sur GET /v1/admin/payments
    Étant donné un marchand possédant des paiements en mode "live" et une clé API de mode "test" préfixée "ps_test_"
    Quand le marchand appelle "GET /v1/admin/payments?mode=live" avec sa clé "ps_test_"
    Alors l'API répond HTTP 200 mais ne retourne aucun paiement "live" avec "total" égal à 0

  Scénario: Conflit M-02 d'idempotence inter-modes test et live
    Étant donné un marchand possédant une clé "ps_test_" et une clé "ps_live_" avec un prestataire actif dans les deux modes
    Quand le marchand crée un paiement en mode "test" avec une "Idempotency-Key" donnée puis réutilise la même clé en mode "live" avec les mêmes montant, devise et pays
    Alors l'API rejette la seconde requête avec HTTP 409 Conflict et le code "IDEMPOTENCY_CONFLICT"

  Scénario: Rejet m-01 d'une Idempotency-Key dépassant 128 caractères
    Étant donné un marchand authentifié initiant un paiement via "POST /v1/payments"
    Quand l'en-tête "Idempotency-Key" contient 129 caractères
    Alors l'API rejette la requête avec HTTP 400 Bad Request et le code "INVALID_REQUEST"

  Scénario: Éligibilité stricte aux paliers de polling sécurité (+15s, +45s, +120s)
    Étant donné un calendrier de polling fixé aux paliers 15, 45 et 120 secondes après création du paiement
    Quand "is_payment_due_for_poll" évalue un paiement créé à T0 avant +15s
    Alors le paiement n'est pas encore éligible au polling
    Et le paiement devient éligible exactement à +15s pour la tentative 0, à +45s pour la tentative 1 et à +120s pour la tentative 2
    Mais dès que le compteur de tentatives atteint ou dépasse 3
    Alors le paiement n'est plus jamais éligible au polling

  Scénario: Polling sécurité MTN MoMo avec transition atomique PENDING vers SUCCEEDED et Outbox
    Étant donné un connecteur configuré avec "requires_polling_fallback=True" et un paiement "PENDING" vieux de 20 secondes
    Quand "PendingPaymentPoller.poll_due_payments" interroge le prestataire et reçoit le statut "SUCCEEDED"
    Alors le paiement transitionne de manière atomique de "PENDING" vers "SUCCEEDED" en base de données
    Et exactement 1 ligne "WebhookDelivery" de type "payment.succeeded" est créée dans l'Outbox transactionnel

  Scénario: Ignorance stricte des prestataires ne nécessitant pas de polling de secours
    Étant donné un connecteur configuré avec "requires_polling_fallback=False" et un paiement "PENDING" vieux de 20 secondes
    Quand "PendingPaymentPoller.poll_due_payments" s'exécute
    Alors la méthode "get_payment_status" du prestataire n'est jamais appelée
    Et le paiement reste à l'état "PENDING" sans création de ligne "WebhookDelivery"

  Scénario: Tolérance aux pannes réseau temporaires et arrêt borné après 3 tentatives de polling
    Étant donné un connecteur configuré avec "requires_polling_fallback=True" dont "get_payment_status" lève alternativement "RuntimeError" et "httpx.HTTPError"
    Quand "PendingPaymentPoller.poll_due_payments" est exécuté successivement aux paliers +15s, +45s, +120s puis +300s
    Alors le poller capture chaque erreur sans planter et incrémente son compteur interne de tentatives
    Et le paiement reste à l'état "PENDING" sans émission de "WebhookDelivery"
    Et aucun appel supplémentaire à "get_payment_status" n'est effectué après la 3e tentative

  Scénario: Protection anti-famine R-01 face aux paiements PENDING épuisés ou obsolètes
    Étant donné un poller configuré avec "batch_size=2" et 2 paiements "PENDING" ayant épuisé leurs 3 tentatives ou âgés de plus de 15 minutes
    Quand un 3e paiement "PENDING" récent âgé de 20 secondes est présent et que "poll_due_payments" s'exécute
    Alors le 3e paiement récent n'est pas affamé par la fenêtre de lot et est interrogé auprès du prestataire
    Et il transitionne vers "SUCCEEDED" avec émission exacte d'une ligne "WebhookDelivery"

  Scénario: Image Docker backend multi-stage non-root avec healthcheck et exclusion des secrets
    Étant donné le fichier "backend/Dockerfile" et le fichier ".dockerignore" à la racine du dépôt
    Quand l'audit de packaging inspecte la structure du Dockerfile et du ".dockerignore"
    Alors le Dockerfile définit au moins 2 étapes "FROM ... AS ...", bascule sur l'utilisateur non-root "payswitch", expose le port "8000" et déclare un "HEALTHCHECK" ciblant "/v1/health"
    Et le Dockerfile n'embarque aucun fichier ".env" ni secret en dur
    Et le fichier ".dockerignore" exclut ".env", ".git", ".venv", "node_modules" et "__pycache__"

  Scénario: Déploiement Docker Compose en profil solo par défaut sans dépendance Redis
    Étant donné le fichier "docker-compose.yml" à la racine du dépôt
    Quand l'orchestration démarre avec le profil par défaut sans activer le profil "ha"
    Alors le service "postgres" utilise l'image "postgres:16-alpine" avec un "healthcheck" et une substitution "${...}" pour le mot de passe
    Et le service "api" configure "DEPLOYMENT_MODE" avec la valeur par défaut "solo", définit un "healthcheck" et dépend de "postgres" avec "condition: service_healthy"
    Et le service "api" n'impose aucune dépendance obligatoire vers "redis"

  Scénario: Activation optionnelle du profil HA Docker Compose avec Redis et worker dédiés
    Étant donné le fichier "docker-compose.yml" à la racine du dépôt
    Quand l'opérateur inspecte les services de haute disponibilité
    Alors le service "redis" utilise l'image "redis:7-alpine" et est cantonné au profil "ha"
    Et le service "worker" est cantonné au profil "ha"
    Et aucun secret en dur ("ps_live_", "sk_live_", clé base64 ou mot de passe sans substitution "${...}") n'est présent dans "docker-compose.yml"

  Scénario: Précision monétaire BIGINT de bout en bout sur XOF, EUR, TND et LYD et rejet des entrées invalides
    Étant donné un marchand authentifié disposant d'un prestataire actif supportant "XOF", "EUR", "TND" et "LYD"
    Quand le marchand convertit puis crée des paiements via "POST /v1/payments" pour "25000" millimes en "TND", "12500" millimes en "LYD", "15000" en "XOF" et "1999" centimes en "EUR"
    Alors l'API crée chaque paiement avec le code HTTP 201 et restitue les montants entiers exacts via "GET /v1/admin/payments" sans aucune perte d'arrondi
    Et la reconversion par "from_minor_units" retourne exactement "25.000", "12.500", "15000" et "19.99"
    Mais quand le marchand soumet une devise inconnue "XXX"
    Alors l'API rejette la requête avec HTTP 400
    Et quand le marchand soumet un montant nul ou négatif
    Alors l'API rejette la requête avec HTTP 422

  Scénario: Latence de bascule CircuitBreaker inférieure à 10 ms sur 50 appels consécutifs
    Étant donné un prestataire primaire dont le circuit est passé à l'état "OPEN" et un prestataire secondaire sain
    Quand l'orchestrateur exécute 50 appels consécutifs "InitiatePaymentUseCase.execute"
    Alors tous les appels basculent vers le prestataire secondaire sans envoyer aucun appel au prestataire primaire
    Et chaque résultat contient un historique "failover_history" non vide indiquant "circuit_open"
    Et la latence moyenne ainsi que le percentile p95 mesurés sur les 50 appels sont strictement inférieurs à 10.0 ms

  Scénario: Smoke E2E complet en Mode Solo sans Redis du paiement jusqu'à la livraison Outbox
    Étant donné une instance FastAPI PaySwitch démarrée en mode "solo" sans Redis avec un prestataire actif et un marchand configuré avec URL et secret webhook
    Quand l'opérateur vérifie "GET /v1/health" puis consulte "GET /v1/admin/providers/catalog" et initie un paiement via "POST /v1/payments"
    Et qu'un webhook PSP entrant signé en HMAC-SHA256 sur "raw_body" confirme le paiement
    Et que "OutboxDispatcher.process_batch" distribue les événements en attente
    Alors le paiement apparaît avec le statut "SUCCEEDED" sur "GET /v1/admin/payments"
    Et la livraison webhook sortante apparaît avec le statut "DELIVERED" sur "GET /v1/admin/webhooks"




