"""@brief Table de précision monétaire ISO 4217 (0, 2 et 3 décimales) pour l'Afrique et l'International."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

ZERO_DECIMAL_CURRENCIES: frozenset[str] = frozenset(
    {"XOF", "XAF", "UGX", "RWF", "GNF", "BIF", "DJF", "KMF", "MGA", "JPY", "KRW"}
)

THREE_DECIMAL_CURRENCIES: frozenset[str] = frozenset({"TND", "LYD", "BHD", "KWD", "OMR", "JOD"})

TWO_DECIMAL_CURRENCIES: frozenset[str] = frozenset(
    {
        "NGN",
        "GHS",
        "KES",
        "TZS",
        "ZAR",
        "ETB",
        "EGP",
        "MAD",
        "DZD",
        "CDF",
        "ZMW",
        "GMD",
        "SLE",
        "MWK",
        "MZN",
        "BWP",
        "NAD",
        "MUR",
        "AOA",
        "ZWG",
        "EUR",
        "USD",
        "GBP",
        "CAD",
        "CHF",
    }
)


def get_currency_decimals(currency: str) -> int:
    """@brief Retourne le nombre de décimales ISO 4217 d'une devise (0, 2 ou 3).

    @param currency Code devise ISO 4217 à 3 lettres (insensible à la casse).
    @return Entier `0`, `2` ou `3`.
    @throws ValueError Si le code devise est malformé ou non supporté.
    """
    code = currency.strip().upper()
    if len(code) != 3 or not code.isalpha():
        raise ValueError(f"Code devise ISO 4217 invalide : {currency!r}")
    if code in ZERO_DECIMAL_CURRENCIES:
        return 0
    if code in THREE_DECIMAL_CURRENCIES:
        return 3
    if code in TWO_DECIMAL_CURRENCIES:
        return 2
    raise ValueError(f"Devise non référencée dans la table de précision : {code!r}")


def to_minor_units(major_amount: Decimal | str | int, currency: str) -> int:
    """@brief Convertit un montant en unités majeures vers un entier `BIGINT` en plus petite unité.

    @param major_amount Montant majeur (ex. `Decimal('25.50')` pour `EUR` ou `'25.000'` pour `TND`).
    @param currency Code devise ISO 4217.
    @return Montant entier strictement positif en plus petite unité monétaire.
    @throws ValueError Si le montant est négatif, nul ou invalide.
    """
    decimals = get_currency_decimals(currency)
    dec_value = Decimal(str(major_amount))
    if dec_value <= 0:
        raise ValueError("Le montant doit être strictement positif.")
    factor = Decimal(10) ** decimals
    minor = (dec_value * factor).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    return int(minor)


def from_minor_units(minor_amount: int, currency: str) -> Decimal:
    """@brief Convertit un montant entier `BIGINT` en unités majeures `Decimal` exactes.

    @param minor_amount Montant entier dans la plus petite unité monétaire.
    @param currency Code devise ISO 4217.
    @return Valeur `Decimal` quantifiée au nombre exact de décimales de la devise.
    """
    decimals = get_currency_decimals(currency)
    if decimals == 0:
        return Decimal(minor_amount)
    factor = Decimal(10) ** decimals
    quantum = Decimal(1) / factor
    return (Decimal(minor_amount) / factor).quantize(quantum)
