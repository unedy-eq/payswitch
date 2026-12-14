"""@brief Coffre cryptographique AES-256-GCM implémentant `SecretCipherPort`."""

from __future__ import annotations

import json
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.infrastructure.config import Settings, get_settings
from app.infrastructure.security.entropy import HybridChaosPool, get_entropy_pool

NONCE_SIZE_BYTES = 12


class CryptoDecryptionError(Exception):
    """@brief Levée lorsqu'un déchiffrement AES-256-GCM échoue (tag, clé ou AAD invalide)."""


def _build_aad(tenant_id: uuid.UUID | str, provider: str) -> bytes:
    """@brief Construit l'AAD authentifié liant cryptographiquement le secret à son tenant et PSP."""
    return f"{tenant_id}:{provider.strip().lower()}".encode()


class AesGcmSecretCipher:
    """@brief Implémentation locale OSS de `SecretCipherPort` (AES-256-GCM + AAD + ChaosPool)."""

    def __init__(
        self,
        settings: Settings | None = None,
        entropy_pool: HybridChaosPool | None = None,
    ) -> None:
        """@brief Initialise le chiffreur avec la configuration et le pool d'entropie."""
        self._settings = settings
        self._pool = entropy_pool

    def encrypt(
        self,
        credentials: dict[str, str],
        *,
        tenant_id: uuid.UUID | str,
        provider: str,
    ) -> tuple[bytes, int]:
        """@brief Chiffre un dictionnaire de clés API PSP en `AES-256-GCM` avec AAD strict."""
        cfg = self._settings or get_settings()
        pool = self._pool or get_entropy_pool()
        key_version = cfg.master_key_version
        aesgcm = AESGCM(cfg.get_encryption_key_bytes(key_version))
        nonce = pool.get_bytes(NONCE_SIZE_BYTES, context=b"payswitch-aesgcm-nonce-v1")
        plaintext = json.dumps(credentials, separators=(",", ":"), sort_keys=True).encode("utf-8")
        aad = _build_aad(tenant_id, provider)
        return nonce + aesgcm.encrypt(nonce, plaintext, aad), key_version

    def decrypt(
        self,
        encrypted_blob: bytes,
        *,
        key_version: int,
        tenant_id: uuid.UUID | str,
        provider: str,
    ) -> dict[str, str]:
        """@brief Déchiffre un blob `AES-256-GCM` en vérifiant strictement l'intégrité et l'AAD."""
        if len(encrypted_blob) <= NONCE_SIZE_BYTES + 16:
            raise CryptoDecryptionError("Blob chiffré invalide ou tronqué.")

        cfg = self._settings or get_settings()
        nonce = encrypted_blob[:NONCE_SIZE_BYTES]
        ciphertext_with_tag = encrypted_blob[NONCE_SIZE_BYTES:]
        aad = _build_aad(tenant_id, provider)

        try:
            key_bytes = cfg.get_encryption_key_bytes(key_version)
            plaintext = AESGCM(key_bytes).decrypt(nonce, ciphertext_with_tag, aad)
            parsed = json.loads(plaintext.decode("utf-8"))
        except (InvalidTag, KeyError, ValueError, UnicodeDecodeError) as exc:
            raise CryptoDecryptionError("Échec d'authentification ou de déchiffrement AES-256-GCM.") from exc

        if not isinstance(parsed, dict):
            raise CryptoDecryptionError("Structure JSON déchiffrée invalide.")
        return {str(k): str(v) for k, v in parsed.items()}


def mask_secret(secret_value: str) -> str:
    """@brief Masque une clé secrète pour affichage UI en ne gardant que les 4 derniers caractères."""
    cleaned = secret_value.strip()
    if len(cleaned) <= 4:
        return "****"
    return f"****{cleaned[-4:]}"
