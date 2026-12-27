# language: fr
Fonctionnalité: Détection et bascule réactive sur quotas PSP sans limite codée en dur
  En tant que plateforme d'orchestration PaySwitch
  Je veux détecter dynamiquement les refus de plafond ou quota renvoyés par les API PSP
  Afin de basculer immédiatement vers un prestataire de secours sans ouvrir à tort le Circuit Breaker
  Et de transmettre le détail des prestataires rejetés aux extensions de routage.

  Scénario: Refus FedaPay pour plafond ou limite entraîne une bascule transparente sans incrémenter le Circuit Breaker
    Étant donné un tenant configuré avec "fedapay" en priorité 1 et "kkiapay" en priorité 2
    Et un "CircuitBreaker" avec un seuil d'ouverture de 3 échecs
    Quand FedaPay répond 5 fois de suite HTTP 422 ou HTTP 400 avec un message de plafond ou de limite dépassée
    Alors le connecteur FedaPay lève "ProviderQuotaExceededError" sans hardcoder de montant plafond
    Et l'orchestrateur bascule chaque paiement vers "kkiapay" avec "failover_used" égal à "True"
    Et "failover_history" contient "provider_quota_rejected" avec le code d'erreur PSP sans fuite de secret
    Et le circuit "fedapay" reste à l'état "CLOSED" avec 0 échec enregistré

  Scénario: Refus CinetPay codes 642, 807, 808 et 809 lèvent ProviderQuotaExceededError contrairement aux exclusions
    Étant donné le connecteur "cinetpay" configuré pour initier un paiement via "POST /v2/payment"
    Quand CinetPay retourne un code "642" (ERROR_AMOUNT_TOO_HIGH), "807", "808" ou "809"
    Alors le connecteur lève "ProviderQuotaExceededError" et permet la bascule réactive
    Mais quand CinetPay retourne "641" (ERROR_AMOUNT_TOO_LOW), "600", HTTP 401, HTTP 500 ou HTTP 429 nu sans mot-clé financier
    Alors le connecteur lève "RuntimeError" et ne lève jamais "ProviderQuotaExceededError"
    Et une erreur HTTP 500 continue d'incrémenter le "CircuitBreaker"

  Scénario: Propagation de rejected_providers et outcome_reason vers InitiationOutcome et finalize_selection
    Étant donné une extension de routage "ContextualRouterExtensionPort" retournant un "reservation_token"
    Quand un prestataire primaire rejette pour quota et qu'un secondaire réussit en mode "auto_finalize_success=True"
    Alors "InitiationOutcome.rejected_providers" contient "(slug, amount, code)" du prestataire rejeté
    Et "finalize_selection" reçoit "rejected_providers" et "outcome_reason"
    Et lorsque "POST /v1/payments" orchestre avec "auto_finalize_success=False"
    Alors "finalize_selection" reçoit "rejected_providers" et "outcome_reason" après commit ou lors d'un rollback "IntegrityError"
    Mais quand une extension de routage historique n'accepte que "(reservation_token, succeeded, selected_provider)"
    Alors la rétro-compatibilité est préservée sans lever de "TypeError"

  Scénario: Non-destructivité garantie de test_connection sur FedaPay, CinetPay et KKiaPay
    Étant donné les trois connecteurs Vague 1 ("fedapay", "cinetpay", "kkiapay")
    Quand "test_connection" est appelé en mode "test" ou "live"
    Alors aucun appel "POST /v1/transactions" ni "POST /v2/payment" n'est émis
    Et seuls les endpoints de sonde non destructifs sont sollicités
