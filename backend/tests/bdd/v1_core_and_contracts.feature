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
