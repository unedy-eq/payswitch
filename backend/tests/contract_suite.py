"""@brief Suite de tests de contrat commune que chacun des 16 connecteurs V1 devra respecter."""

from __future__ import annotations

from app.domain.ports import BasePaymentProvider


def assert_provider_contract(provider: BasePaymentProvider) -> None:
    """@brief Valide statiquement qu'un connecteur respecte les invariants du cœur Open Source.

    @param provider Instance de connecteur découverte via `manifest.yaml` + `adapter.py`.
    """
    manifest = provider.manifest
    assert manifest.slug == manifest.slug.lower().strip()
    assert len(manifest.slug) > 0
    assert len(manifest.display_name) > 0
    assert len(manifest.currencies) > 0
    assert len(manifest.countries) > 0
    assert len(manifest.methods) > 0
    assert provider.provider_name == manifest.slug
    assert not hasattr(provider, "get_balance") or callable(getattr(provider, "get_balance", None)) is False, (
        "La logique propriétaire get_balance doit vivre dans payswitch-cloud, pas dans le connecteur OSS."
    )
