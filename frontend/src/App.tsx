import { useEffect, useState } from "react";
import { fetchProviderCatalog, type ProviderCatalogEntry } from "./api/client";

/**
 * @brief Squelette initial du Dashboard Admin OSS PaySwitch.
 * @return Arbre React minimal prêt pour l'intégration S1/S2.
 */
export function App() {
  const [providers, setProviders] = useState<ProviderCatalogEntry[]>([]);
  const [statusMessage, setStatusMessage] = useState<string>("Chargement du catalogue PSP...");

  useEffect(() => {
    let active = true;
    fetchProviderCatalog()
      .then((items) => {
        if (!active) return;
        setProviders(items);
        setStatusMessage(`${String(items.length)} connecteur(s) découvert(s).`);
      })
      .catch(() => {
        if (!active) return;
        setStatusMessage("API locale hors ligne : démarrez FastAPI sur :8000.");
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <main>
      <h1>PaySwitch Dashboard OSS (Squelette Technique)</h1>
      <p>{statusMessage}</p>
      <ul>
        {providers.map((p) => (
          <li key={p.slug}>
            {p.display_name} ({p.region})
          </li>
        ))}
      </ul>
    </main>
  );
}
