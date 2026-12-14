"""@brief Serveur MCP stdio Open Source pour agents de code Unedy (catalogue PSP & validation YAML)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml

REQUIRED_MANIFEST_FIELDS: tuple[str, ...] = ("slug", "display_name", "region", "countries", "currencies", "methods")
DEFAULT_CONNECTORS_DIR = Path(__file__).resolve().parents[2] / "backend" / "app" / "connectors"


def validate_manifest_yaml(yaml_content: str) -> dict[str, Any]:
    """@brief Valide un `manifest.yaml` de connecteur PSP via `yaml.safe_load` sans exécution de code.

    @param yaml_content Contenu brut du fichier YAML soumis par un agent ou développeur.
    @return Dictionnaire `{valid, errors, slug, summary}`.
    """
    try:
        parsed = yaml.safe_load(yaml_content)
    except yaml.YAMLError as exc:
        return {"valid": False, "errors": [f"YAML invalide : {exc}"], "slug": None}

    if not isinstance(parsed, dict):
        return {"valid": False, "errors": ["La racine YAML doit être un objet clé/valeur."], "slug": None}

    errors: list[str] = []
    for field in REQUIRED_MANIFEST_FIELDS:
        value = parsed.get(field)
        if not value:
            errors.append(f"Champ obligatoire manquant ou vide : {field}")

    slug = str(parsed.get("slug", "")).strip().lower()
    if slug and not slug.replace("_", "").isalnum():
        errors.append("slug doit contenir uniquement des lettres minuscules, chiffres ou '_'.")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "slug": slug or None,
        "countries_count": len(parsed.get("countries", []) or []),
        "currencies_count": len(parsed.get("currencies", []) or []),
    }


def list_providers(connectors_dir: Path = DEFAULT_CONNECTORS_DIR) -> list[dict[str, Any]]:
    """@brief Liste tous les manifests YAML découverts dans `backend/app/connectors/`.

    @param connectors_dir Répertoire racine des dossiers connecteurs.
    @return Liste triée de résumés de manifests valides.
    """
    if not connectors_dir.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for folder in sorted(connectors_dir.iterdir()):
        manifest_path = folder / "manifest.yaml"
        if not folder.is_dir() or folder.name.startswith("_") or not manifest_path.is_file():
            continue
        parsed = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and parsed.get("slug"):
            items.append(parsed)
    return items


def get_provider_manifest(slug: str, connectors_dir: Path = DEFAULT_CONNECTORS_DIR) -> dict[str, Any] | None:
    """@brief Retourne le manifest complet d'un connecteur donné par son slug.

    @param slug Identifiant normalisé du connecteur (ex. `flutterwave`).
    @param connectors_dir Répertoire racine des dossiers connecteurs.
    @return Dictionnaire YAML parsé ou `None` si absent.
    """
    normalized = slug.strip().lower()
    if not normalized.replace("_", "").isalnum():
        return None
    manifest_path = connectors_dir / normalized / "manifest.yaml"
    if not manifest_path.is_file():
        return None
    parsed = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    return parsed if isinstance(parsed, dict) else None


def handle_jsonrpc_request(request: dict[str, Any]) -> dict[str, Any]:
    """@brief Traite une requête JSON-RPC 2.0 MCP (`initialize`, `tools/list`, `tools/call`).

    @param request Requête JSON-RPC parsée.
    @return Réponse JSON-RPC 2.0 conforme.
    """
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "payswitch-mcp-oss", "version": "0.1.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {"name": "list_providers", "description": "Liste les connecteurs PSP découverts."},
                    {"name": "get_provider_manifest", "description": "Lit le manifest.yaml d'un PSP."},
                    {"name": "validate_manifest_yaml", "description": "Valide un manifest YAML PSP."},
                ]
            },
        }
    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        if name == "list_providers":
            payload: Any = list_providers()
        elif name == "get_provider_manifest":
            payload = get_provider_manifest(str(args.get("slug", "")))
        elif name == "validate_manifest_yaml":
            payload = validate_manifest_yaml(str(args.get("yaml_content", "")))
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Outil inconnu: {name}"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]},
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Méthode inconnue: {method}"}}


def main() -> None:
    """@brief Point d'entrée stdio du serveur MCP Open Source PaySwitch."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        response = handle_jsonrpc_request(json.loads(line))
        sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
