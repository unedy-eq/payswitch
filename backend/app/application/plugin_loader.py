"""@file plugin_loader.py
@brief Auto-découverte des connecteurs PSP (`Plugin-per-Folder` + `entry_points`).
"""

from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from app.domain.entities import CredentialFieldSchema, ProviderManifest
from app.domain.ports import AppExtensionHook, BasePaymentProvider

logger = logging.getLogger(__name__)


class ProviderNotFoundError(KeyError):
    """@brief Levée lorsqu'un slug de prestataire n'est pas enregistré dans le registre."""


def parse_manifest_file(manifest_path: Path) -> ProviderManifest:
    """@brief Charge et valide un fichier `manifest.yaml` d'un dossier connecteur PSP.

    @param manifest_path Chemin absolu vers le fichier `manifest.yaml`.
    @return Objet `ProviderManifest` immuable.
    @throws ValueError Si des champs obligatoires manquent ou sont invalides.
    """
    raw_data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise ValueError(f"Manifest YAML invalide : {manifest_path}")

    slug = str(raw_data.get("slug", "")).strip().lower()
    display_name = str(raw_data.get("display_name", "")).strip()
    region = str(raw_data.get("region", "")).strip()
    if not slug or not display_name:
        raise ValueError(f"slug et display_name sont requis dans {manifest_path}")

    fields_raw = raw_data.get("credentials_schema", [])
    cred_fields = tuple(
        CredentialFieldSchema(
            name=str(item["name"]),
            label=str(item.get("label", item["name"])),
            secret=bool(item.get("secret", True)),
            required=bool(item.get("required", True)),
            placeholder=str(item.get("placeholder", "")),
        )
        for item in fields_raw
    )

    return ProviderManifest(
        slug=slug,
        display_name=display_name,
        region=region,
        countries=frozenset(str(c).upper() for c in raw_data.get("countries", [])),
        currencies=frozenset(str(c).upper() for c in raw_data.get("currencies", [])),
        methods=frozenset(str(m).lower() for m in raw_data.get("methods", [])),
        credentials_schema=cred_fields,
        supports_sandbox=bool(raw_data.get("supports_sandbox", True)),
        supports_refund=bool(raw_data.get("supports_refund", True)),
        supports_balance=bool(raw_data.get("supports_balance", False)),
        supports_payout=bool(raw_data.get("supports_payout", False)),
        requires_polling_fallback=bool(raw_data.get("requires_polling_fallback", False)),
        requires_webhook_verification=bool(raw_data.get("requires_webhook_verification", False)),
    )


class ProviderRegistry:
    """@brief Registre central permettant d'enregistrer, découvrir et résoudre les connecteurs PSP."""

    def __init__(self) -> None:
        """@brief Initialise un registre vide."""
        self._providers: dict[str, BasePaymentProvider] = {}

    def register(self, provider: BasePaymentProvider) -> None:
        """@brief Enregistre un connecteur PSP sous son slug normalisé.

        @param provider Instance implémentant `BasePaymentProvider`.
        @throws ValueError Si le slug est vide.
        """
        slug = provider.provider_name.strip().lower()
        if not slug:
            raise ValueError("provider_name ne peut pas être vide.")
        self._providers[slug] = provider

    def get(self, slug: str) -> BasePaymentProvider:
        """@brief Résout un connecteur enregistré à partir de son slug.

        @param slug Identifiant du prestataire (ex. `flutterwave`, `fedapay`).
        @return Instance `BasePaymentProvider`.
        @throws ProviderNotFoundError Si aucun connecteur ne correspond à ce slug.
        """
        normalized = slug.strip().lower()
        if normalized not in self._providers:
            raise ProviderNotFoundError(f"Prestataire inconnu ou non enregistré : {normalized!r}")
        return self._providers[normalized]

    def list_manifests(self) -> list[ProviderManifest]:
        """@brief Retourne tous les manifests découverts triés par slug pour générer l'UI.

        @return Liste des `ProviderManifest`.
        """
        return [self._providers[slug].manifest for slug in sorted(self._providers.keys())]

    def list_slugs(self) -> list[str]:
        """@brief Retourne la liste triée des slugs enregistrés.

        @return Liste alphabétique des slugs.
        """
        return sorted(self._providers.keys())

    def discover_from_directory(
        self,
        connectors_dir: Path,
        *,
        dependencies: dict[str, Any] | None = None,
    ) -> int:
        """@brief Scanne `connectors/<slug>/` et charge chaque connecteur possédant `manifest.yaml` + `adapter.py`.

        @param connectors_dir Répertoire racine des dossiers connecteurs.
        @param dependencies Dépendances techniques injectées (ex. `http_client`, `token_cache`).
        @return Nombre de connecteurs enregistrés.
        """
        if not connectors_dir.is_dir():
            return 0

        loaded = 0
        deps = dependencies or {}
        for folder in sorted(connectors_dir.iterdir()):
            if not folder.is_dir() or folder.name.startswith("_"):
                continue
            manifest_path = folder / "manifest.yaml"
            adapter_path = folder / "adapter.py"
            if not (manifest_path.is_file() and adapter_path.is_file()):
                continue

            manifest = parse_manifest_file(manifest_path)
            module_name = f"payswitch_connector_{manifest.slug}"
            spec = importlib.util.spec_from_file_location(module_name, adapter_path)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            factory: Callable[..., BasePaymentProvider] | None = getattr(module, "create_adapter", None)
            if factory is None:
                logger.warning("Connecteur %s ignoré : fonction create_adapter absente.", folder)
                continue

            adapter = factory(manifest=manifest, **deps)
            self.register(adapter)
            loaded += 1
        return loaded


def load_external_app_extensions(app: Any, group: str = "payswitch.extensions") -> list[str]:
    """@brief Découvre et monte les extensions externes (ex. `payswitch-cloud`) via entry_points.

    @param app Instance d'application FastAPI.
    @param group Nom du groupe `entry_points` Python.
    @return Liste des noms d'extensions chargées avec succès.
    """
    loaded_names: list[str] = []
    for entry_point in importlib.metadata.entry_points(group=group):
        ext_factory = entry_point.load()
        extension: AppExtensionHook = ext_factory() if callable(ext_factory) else ext_factory
        extension.register(app)
        loaded_names.append(getattr(extension, "extension_name", entry_point.name))
    return loaded_names
