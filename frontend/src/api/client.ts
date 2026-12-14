/**
 * @brief Client HTTP minimal typé pour le Dashboard Admin PaySwitch OSS.
 * @note Les jetons de session sont conservés uniquement en mémoire JS (jamais en localStorage).
 */

export interface ProviderCatalogEntry {
  slug: string;
  display_name: string;
  region: string;
  countries: string[];
  currencies: string[];
  methods: string[];
  supports_sandbox: boolean;
  supports_refund: boolean;
}

const DEFAULT_API_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

/**
 * @brief Récupère le catalogue auto-généré des connecteurs PSP actifs depuis l'API Core.
 * @param baseUrl URL de base de l'API FastAPI.
 * @return Liste typée des connecteurs découverts.
 * @throws Error Si la requête échoue ou retourne un statut non-2xx.
 */
export async function fetchProviderCatalog(
  baseUrl: string = DEFAULT_API_BASE,
): Promise<ProviderCatalogEntry[]> {
  const response = await fetch(`${baseUrl.replace(/\/$/, "")}/v1/catalog/providers`, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`Catalogue indisponible (HTTP ${String(response.status)})`);
  }
  return (await response.json()) as ProviderCatalogEntry[];
}
