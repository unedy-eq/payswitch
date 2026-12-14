"""@brief Catalogue auto-découvert des connecteurs PSP (`manifest.yaml`) pour génération UI."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.infrastructure.http.container import RuntimeContainer
from app.infrastructure.http.deps import AuthenticatedContext, get_authenticated_context, get_container

router = APIRouter(prefix="/v1/admin/providers", tags=["admin-providers-catalog"])


class CredentialFieldOut(BaseModel):
    """@brief Champ BYOK déclaré par un connecteur pour générer dynamiquement les formulaires."""

    name: str
    label: str
    secret: bool
    required: bool
    placeholder: str


class ProviderCatalogItem(BaseModel):
    """@brief Métadonnées publiques d'un connecteur découvert dans `connectors/<slug>/`."""

    slug: str
    display_name: str
    region: str
    countries: list[str]
    currencies: list[str]
    methods: list[str]
    supports_sandbox: bool
    supports_refund: bool
    credentials_schema: list[CredentialFieldOut]


@router.get("/catalog", response_model=list[ProviderCatalogItem])
async def get_providers_catalog(
    _ctx: AuthenticatedContext = Depends(get_authenticated_context),
    container: RuntimeContainer = Depends(get_container),
) -> list[ProviderCatalogItem]:
    """@brief Retourne les schémas `manifest.yaml` de tous les connecteurs chargés."""
    manifests = container.registry.list_manifests()
    return [
        ProviderCatalogItem(
            slug=m.slug,
            display_name=m.display_name,
            region=m.region,
            countries=sorted(m.countries),
            currencies=sorted(m.currencies),
            methods=sorted(m.methods),
            supports_sandbox=m.supports_sandbox,
            supports_refund=m.supports_refund,
            credentials_schema=[
                CredentialFieldOut(
                    name=f.name,
                    label=f.label,
                    secret=f.secret,
                    required=f.required,
                    placeholder=f.placeholder,
                )
                for f in m.credentials_schema
            ],
        )
        for m in manifests
    ]
