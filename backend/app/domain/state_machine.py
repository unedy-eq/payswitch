"""@brief Règles pures de la machine à états des paiements PaySwitch."""

from __future__ import annotations

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "CREATED": frozenset({"PENDING", "FAILED", "EXPIRED"}),
    "PENDING": frozenset({"SUCCEEDED", "FAILED", "EXPIRED"}),
    "SUCCEEDED": frozenset({"REFUNDED"}),
    "FAILED": frozenset(),
    "EXPIRED": frozenset(),
    "REFUNDED": frozenset(),
}


def can_transition(current_status: str, target_status: str) -> bool:
    """@brief Vérifie si la transition d'état `current_status -> target_status` est licite.

    @param current_status Statut actuel en base de données.
    @param target_status Nouveau statut demandé.
    @return `True` si la transition est autorisée, `False` sinon.
    """
    allowed = ALLOWED_TRANSITIONS.get(current_status, frozenset())
    return target_status in allowed
