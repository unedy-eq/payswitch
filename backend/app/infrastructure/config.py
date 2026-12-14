"""@brief Configuration centrale PaySwitch validée strictement via Pydantic Settings."""

from __future__ import annotations

import base64
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """@brief Paramètres d'environnement PaySwitch (Solo autonome sans Redis ou HA)."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_debug: bool = False
    app_base_url: str = "http://localhost:8000"
    dashboard_url: str = "http://localhost:3000"
    deployment_mode: Literal["solo", "ha"] = "solo"

    database_url: str = "postgresql+asyncpg://payswitch:change_me_dev@localhost:5432/payswitch"
    redis_url: str | None = "redis://localhost:6379/0"

    master_encryption_key: str = Field(..., min_length=32)
    master_key_version: int = Field(default=1, ge=1, le=32767)
    previous_encryption_keys: dict[int, str] = Field(default_factory=dict)

    ip_hash_salt: str = Field(..., min_length=16)
    admin_session_secret: str = Field(..., min_length=32)

    entropy_external_enabled: bool = True
    entropy_drand_url: str = "https://api.drand.sh/public/latest"
    entropy_refresh_seconds: int = Field(default=60, ge=10, le=3600)

    circuit_failure_threshold: int = Field(default=5, ge=1, le=100)
    circuit_recovery_seconds: float = Field(default=60.0, ge=5.0, le=600.0)
    bulkhead_max_concurrent: int = Field(default=25, ge=1, le=500)
    outbox_poll_interval_seconds: float = Field(default=2.0, ge=0.2, le=60.0)
    rate_limit_requests_per_minute: int = Field(default=120, ge=1, le=10000)

    @field_validator("master_encryption_key")
    @classmethod
    def validate_master_key_length(cls, value: str) -> str:
        """@brief Vérifie que la clé maître décode exactement vers 32 octets (AES-256).

        @param value Chaîne base64 issue de `MASTER_ENCRYPTION_KEY`.
        @return La chaîne base64 validée.
        @throws ValueError Si le décodage base64 échoue ou si la taille diffère de 32 octets.
        """
        try:
            raw = base64.b64decode(value, validate=True)
        except Exception as exc:
            raise ValueError("MASTER_ENCRYPTION_KEY doit être encodée en base64 valide.") from exc
        if len(raw) != 32:
            raise ValueError(f"MASTER_ENCRYPTION_KEY doit décoder vers 32 octets (reçu : {len(raw)}).")
        return value

    def get_encryption_key_bytes(self, version: int | None = None) -> bytes:
        """@brief Retourne les 32 octets bruts de la clé maître pour une version donnée.

        @param version Numéro de version souhaité (par défaut `master_key_version`).
        @return Clé symétrique brute de 32 octets.
        """
        target = self.master_key_version if version is None else version
        if target == self.master_key_version:
            return base64.b64decode(self.master_encryption_key)
        encoded = self.previous_encryption_keys[target]
        raw = base64.b64decode(encoded)
        if len(raw) != 32:
            raise ValueError(f"Clé historique version {target} invalide (taille != 32 octets).")
        return raw


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """@brief Retourne l'instance singleton mise en cache de `Settings`."""
    return Settings()  # type: ignore[call-arg]
