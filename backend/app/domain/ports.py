"""@file ports.py
@brief Ports abstraits hexagonaux et points d'extension vers `payswitch-cloud`.
"""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any, Protocol

from app.domain.entities import (
    CircuitSnapshot,
    NormalizedWebhookEvent,
    OutboxJob,
    PaymentCandidate,
    ProviderManifest,
    ProviderPaymentResult,
    ProviderTransactionDetails,
    RoutingContext,
    RoutingDecision,
)


class CircuitStateStorePort(Protocol):
    """@brief Port de persistance de l'état du Circuit Breaker (RAM Solo ou Redis HA)."""

    async def get(self, key: str) -> CircuitSnapshot:
        """@brief Lit l'état courant du circuit pour un prestataire donné."""
        ...

    async def set(self, key: str, snapshot: CircuitSnapshot) -> None:
        """@brief Met à jour l'état du circuit pour un prestataire donné."""
        ...


class TokenCachePort(Protocol):
    """@brief Port de cache des tokens OAuth éphémères PSP (RAM Solo ou Redis HA)."""

    async def get_token(self, cache_key: str) -> str | None:
        """@brief Retourne un token OAuth encore valide s'il est en cache, sinon `None`."""
        ...

    async def set_token(self, cache_key: str, token: str, ttl_seconds: int) -> None:
        """@brief Met en cache un token OAuth avec une durée de vie bornée."""
        ...


class SecretCipherPort(Protocol):
    """@brief Port d'extension chiffrement (AES-256-GCM local OSS ou KMS managé `payswitch-cloud`)."""

    def encrypt(
        self,
        credentials: dict[str, str],
        *,
        tenant_id: uuid.UUID | str,
        provider: str,
    ) -> tuple[bytes, int]:
        """@brief Chiffre un dictionnaire de secrets et retourne `(blob, key_version)`."""
        ...

    def decrypt(
        self,
        encrypted_blob: bytes,
        *,
        key_version: int,
        tenant_id: uuid.UUID | str,
        provider: str,
    ) -> dict[str, str]:
        """@brief Déchiffre et authentifie un blob de secrets."""
        ...


class RateLimiterPort(Protocol):
    """@brief Port de limitation de débit (mémoire Solo ou Redis HA)."""

    async def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """@brief Vérifie si la requête est autorisée et retourne `(ok, retry_after_seconds)`."""
        ...


class RouterExtensionPort(Protocol):
    """@brief Port d'extension routage (priorité OSS ou Smart Routing `payswitch-cloud`)."""

    async def rank_candidates(
        self,
        candidates: Sequence[PaymentCandidate],
        *,
        country: str,
        currency: str,
        payment_method: str | None,
    ) -> list[PaymentCandidate]:
        """@brief Trie les prestataires compatibles par ordre de préférence d'exécution."""
        ...


class ContextualRouterExtensionPort(RouterExtensionPort, Protocol):
    """@brief Extension optionnelle supportant le contexte transactionnel et les réservations."""

    # @brief Ordonnance les candidats avec contexte transactionnel et vérifications pré-vol.
    async def select_candidates(
        self,
        candidates: Sequence[PaymentCandidate],
        *,
        context: RoutingContext,
    ) -> RoutingDecision:
        """@brief Ordonnance les candidats avec contexte transactionnel et vérifications pré-vol.

        @param candidates Candidats compatibles avec le couple pays/devise/méthode.
        @param context Contexte transactionnel immuable de la requête courante.
        @return Décision ordonnée incluant l'historique pré-vol et un jeton de réservation optionnel.
        """
        ...

    # @brief Confirme ou libère une réservation émise par select_candidates.
    async def finalize_selection(
        self,
        reservation_token: str | None,
        *,
        succeeded: bool,
        selected_provider: str | None,
        rejected_providers: Sequence[tuple[str, int, str | None]] = (),
        succeeded_amount: int | None = None,
        tenant_id: uuid.UUID | None = None,
        mode: str | None = None,
        currency: str | None = None,
        outcome_reason: str | None = None,
    ) -> None:
        """@brief Confirme ou libère une réservation émise par `select_candidates`.

        @param reservation_token Jeton de réservation retourné par `select_candidates`.
        @param succeeded Indique si l'initiation de paiement a abouti.
        @param selected_provider Slug du prestataire retenu en cas de succès.
        @param rejected_providers Liste des prestataires rejetés pour quota `(slug, montant, code)`.
        @param succeeded_amount Montant du paiement confirmé en cas de succès.
        @param tenant_id Identifiant UUID du tenant propriétaire.
        @param mode Environnement d'exécution (`test` ou `live`).
        @param currency Code devise ISO 4217.
        @param outcome_reason Raison structurée de l'issue du routage.
        """
        ...


class TransactionDetailsVerifierPort(Protocol):
    """@brief Extension optionnelle retournant statut, montant et devise vérifiés côté PSP."""

    # @brief Vérifie le statut, le montant, la devise et la référence partenaire auprès du PSP.
    async def verify_transaction_details(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
    ) -> ProviderTransactionDetails:
        """@brief Interroge l'API du PSP pour obtenir les détails complets de la transaction.

        @param credentials Identifiants serveur déchiffrés du tenant.
        @param mode Mode d'exécution (`test`, `sandbox` ou `live`).
        @param provider_reference Référence transactionnelle côté prestataire.
        @return Détails normalisés `ProviderTransactionDetails`.
        """
        ...


class AppExtensionHook(Protocol):
    """@brief Point de montage d'extensions externes (ex. `payswitch-cloud`) via entry_points."""

    extension_name: str

    def register(self, app: Any) -> None:
        """@brief Enregistre des routes, middlewares ou dépendances supplémentaires sur l'app."""
        ...


class OutboxRepositoryPort(Protocol):
    """@brief Port d'accès à la file transactionnelle Outbox (Mode Solo PostgreSQL ou HA)."""

    async def claim_due_jobs(self, batch_size: int = 20) -> list[OutboxJob]:
        """@brief Verrouille et récupère un lot de tâches prêtes via `FOR UPDATE SKIP LOCKED`."""
        ...

    async def mark_delivered(self, job_id: uuid.UUID, http_status: int) -> None:
        """@brief Marque un webhook sortant comme délivré avec succès."""
        ...

    async def schedule_retry(
        self,
        job_id: uuid.UUID,
        *,
        attempts: int,
        http_status: int | None,
        next_retry_at: Any,
        dead_letter: bool,
    ) -> None:
        """@brief Programme la prochaine tentative avec backoff ou passe en `DEAD_LETTER`."""
        ...


class BasePaymentProvider(ABC):
    """@brief Contrat abstrait pur du cœur Open Source pour tous les connecteurs PSP."""

    manifest: ProviderManifest

    @property
    def provider_name(self) -> str:
        """@brief Slug normalisé du connecteur issu de son `manifest.yaml`."""
        return self.manifest.slug

    @abstractmethod
    async def test_connection(self, credentials: dict[str, str], mode: str) -> bool:
        """@brief Vérifie la validité réelle des clés API auprès du prestataire."""

    @abstractmethod
    async def create_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        *,
        amount: int,
        currency: str,
        country: str,
        description: str,
        return_url: str,
        cancel_url: str | None,
        customer: dict[str, str],
        idempotency_key: str,
        webhook_url: str,
        payment_method: str | None = None,
    ) -> ProviderPaymentResult:
        """@brief Crée une session/transaction chez le PSP et retourne URL ou statut push."""

    @abstractmethod
    async def get_payment_status(self, credentials: dict[str, str], mode: str, provider_reference: str) -> str:
        """@brief Interroge l'API du PSP pour synchroniser le statut courant."""

    @abstractmethod
    def verify_and_parse_webhook(
        self,
        credentials: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> NormalizedWebhookEvent:
        """@brief Vérifie la signature cryptographique (temps constant) et normalise le webhook."""

    @abstractmethod
    async def refund_payment(
        self,
        credentials: dict[str, str],
        mode: str,
        provider_reference: str,
        amount: int | None = None,
    ) -> bool:
        """@brief Déclenche un remboursement total ou partiel si supporté par le PSP."""
