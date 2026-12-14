"""@brief Générateur d'entropie hybride (Hybrid ChaosPool) inspiré de Cloudflare LavaRand."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import struct
import threading
import time
from typing import Protocol

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger(__name__)


class EntropySource(Protocol):
    """@brief Interface plugin pour toute source d'entropie externe ou physique."""

    source_name: str

    async def collect(self) -> bytes:
        """@brief Collecte un échantillon d'entropie brut de façon asynchrone."""
        ...


class DrandEntropySource:
    """@brief Source asynchrone collectant la balise aléatoire distribuée drand."""

    source_name: str = "drand"

    def __init__(self, endpoint_url: str, timeout_seconds: float = 2.0) -> None:
        """@brief Initialise la source drand avec un timeout réseau strict non bloquant."""
        self._endpoint_url = endpoint_url
        self._timeout = timeout_seconds

    async def collect(self) -> bytes:
        """@brief Récupère la dernière valeur `randomness` publiée par drand."""
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.get(self._endpoint_url)
                response.raise_for_status()
                payload = response.json()
                hex_random = str(payload.get("randomness", ""))
                return bytes.fromhex(hex_random) if hex_random else b""
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("Source d'entropie drand indisponible (repli OS CSPRNG) : %s", exc)
            return b""


class HybridChaosPool:
    """@brief Pool d'entropie hybride thread-safe mélangeant OS CSPRNG, micro-jitter et plugins."""

    def __init__(self) -> None:
        """@brief Initialise l'état interne du pool avec 64 octets OS et l'horloge ns."""
        self._lock = threading.Lock()
        self._state: bytes = hashlib.sha3_512(
            os.urandom(64) + struct.pack(">QQ", time.time_ns(), time.perf_counter_ns())
        ).digest()
        self._external_salt: bytes = os.urandom(32)
        self._sources: list[EntropySource] = []

    def register_source(self, source: EntropySource) -> None:
        """@brief Enregistre dynamiquement un plugin d'entropie (drand, QRNG, webcam, TRNG)."""
        with self._lock:
            self._sources.append(source)

    def feed(self, sample: bytes) -> None:
        """@brief Injecte de l'entropie supplémentaire (jitter requête, capteur) dans le pool."""
        if not sample:
            return
        jitter = struct.pack(">QQ", time.perf_counter_ns(), time.time_ns())
        with self._lock:
            self._state = hashlib.sha3_512(self._state + sample + jitter).digest()

    async def refresh_external_sources(self) -> int:
        """@brief Collecte de manière asynchrone et non bloquante les sources enregistrées."""
        with self._lock:
            sources_snapshot = list(self._sources)

        contributed = 0
        collected_chunks: list[bytes] = []
        for source in sources_snapshot:
            sample = await source.collect()
            if sample:
                collected_chunks.append(sample)
                contributed += 1

        if collected_chunks:
            combined = hashlib.sha3_512(b"".join(collected_chunks)).digest()
            with self._lock:
                self._external_salt = hashlib.sha256(self._external_salt + combined + os.urandom(16)).digest()
                self._state = hashlib.sha3_512(self._state + combined).digest()
        return contributed

    def get_bytes(self, length: int, context: bytes = b"payswitch-hybrid-csprng-v1") -> bytes:
        """@brief Génère `length` octets cryptographiquement sûrs via `HKDF-SHA256`."""
        if length <= 0 or length > 8160:
            raise ValueError("length doit être compris entre 1 et 8160 octets.")

        os_random = os.urandom(64)
        t0 = time.perf_counter_ns()
        t1 = time.perf_counter_ns()
        jitter = struct.pack(">QQQ", t0, t1, t1 - t0)

        with self._lock:
            ikm = os_random + self._state + jitter
            salt = self._external_salt
            self._state = hashlib.sha3_512(self._state + os_random + jitter).digest()

        hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=context)
        return hkdf.derive(ikm)

    def get_urlsafe_token(self, nbytes: int = 32, context: bytes = b"payswitch-token-v1") -> str:
        """@brief Génère un jeton URL-safe (base64 sans padding) dérivé du pool hybride."""
        raw = self.get_bytes(nbytes, context=context)
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


_default_pool = HybridChaosPool()


def get_entropy_pool() -> HybridChaosPool:
    """@brief Retourne l'instance globale du `HybridChaosPool`."""
    return _default_pool
