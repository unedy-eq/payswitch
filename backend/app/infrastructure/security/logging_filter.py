"""@file logging_filter.py
@brief Filtre de journalisation anti-fuite de secrets (`S-05` : Bearer, clés API et webhooks).
"""

from __future__ import annotations

import logging
import re

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\b(ps_(?:live|test)_[A-Za-z0-9_\-]+)"), "[REDACTED_PS_KEY]"),
    (re.compile(r"\b(ps_sess_[A-Za-z0-9._\-]+)"), "[REDACTED_PS_SESS]"),
    (re.compile(r"\b(ps_ck_[A-Za-z0-9._\-]+)"), "[REDACTED_PS_CK]"),
    (re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9_\-]+)"), "[REDACTED_SK_KEY]"),
    (re.compile(r"\b(whsec_[A-Za-z0-9_\-]+)"), "[REDACTED_WHSEC]"),
    (
        re.compile(
            r'(["\']?(?:secret_key|private_key|api_key|api_secret|master_encryption_key|password|token)["\']?\s*[:=]\s*["\']?)[^"\'\s,}]+',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)


def redact_sensitive_text(message: str) -> str:
    """@brief Masque les secrets connus (`ps_live_`, `Bearer`, `sk_live_`, `whsec_`) dans une chaîne.

    @param message Chaîne de log brute.
    @return Chaîne assainie sans secret exploitable.
    """
    sanitized = message
    for pattern, replacement in _SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


class SensitiveDataFilter(logging.Filter):
    """@brief Filtre Python `logging.Filter` empêchant toute fuite de secret dans les logs (`S-05`)."""

    def filter(self, record: logging.LogRecord) -> bool:
        """@brief Assainit le message formaté et les arguments avant émission du log.

        @param record Enregistrement `logging.LogRecord` entrant.
        @return Toujours `True` après masquage des secrets éventuels.
        """
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(
                redact_sensitive_text(arg) if isinstance(arg, str) else arg for arg in record.args
            )
        return True
