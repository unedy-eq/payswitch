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
