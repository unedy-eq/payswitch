"""@brief Entités et objets de valeur du domaine métier PaySwitch."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class CircuitStatus(StrEnum):
    """@brief États du Circuit Breaker protégeant chaque prestataire PSP."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


@dataclass(frozen=True)
class CredentialFieldSchema:
    """@brief Description d'un champ de clé BYOK déclaré dans `manifest.yaml`."""

    name: str
    label: str
    secret: bool = True
    required: bool = True
    placeholder: str = ""


@dataclass(frozen=True)
class ProviderManifest:
    """@brief Métadonnées déclaratives d'un connecteur PSP issues de `manifest.yaml`."""

    slug: str
    display_name: str
    region: str
    countries: frozenset[str]
    currencies: frozenset[str]
    methods: frozenset[str]
    credentials_schema: tuple[CredentialFieldSchema, ...]
    supports_sandbox: bool = True
    supports_refund: bool = True
    supports_balance: bool = False
    supports_payout: bool = False
    requires_polling_fallback: bool = False


@dataclass(frozen=True)
class ProviderPaymentResult:
    """@brief Résultat normalisé retourné après création d'un paiement chez un PSP."""

    provider_reference: str
    checkout_url: str | None
    status: str
    raw_meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class NormalizedWebhookEvent:
    """@brief Événement webhook normalisé indépendant du prestataire."""

    provider_reference: str
    new_status: str
    event_type: str
    raw_event_id: str | None = None
    provider_fee: int | None = None
    net_amount: int | None = None


@dataclass(frozen=True)
class PaymentCandidate:
    """@brief Candidat PSP actif pour le routage d'une transaction."""

    provider: str
    priority: int
    supported_countries: frozenset[str]
    credentials: dict[str, str]


@dataclass(frozen=True)
class CircuitSnapshot:
    """@brief État instantané du Circuit Breaker d'un PSP dans un store Solo ou HA."""

    status: CircuitStatus = CircuitStatus.CLOSED
    failure_count: int = 0
    opened_at_epoch: float | None = None


@dataclass(frozen=True)
class OutboxJob:
    """@brief Tâche asynchrone persistée dans l'Outbox (webhook sortant ou polling)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    payment_id: uuid.UUID
    event_type: str
    payload: dict[str, Any]
    attempts: int
    next_retry_at: datetime | None
