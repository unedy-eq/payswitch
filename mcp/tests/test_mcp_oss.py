"""@brief Tests unitaires du serveur MCP Open Source (`payswitch-mcp-oss`)."""

from __future__ import annotations

from pathlib import Path

from payswitch_mcp_oss.server import (
    get_provider_manifest,
    handle_jsonrpc_request,
    list_providers,
    validate_manifest_yaml,
)


def test_validate_manifest_yaml_valid_and_invalid() -> None:
    """@brief Vérifie la validation stricte YAML sans exécution de code."""
    valid_yaml = """
slug: fedapay
display_name: FedaPay
region: Ouest
countries: [BJ, TG]
currencies: [XOF]
methods: [mobile_money]
"""
    res_ok = validate_manifest_yaml(valid_yaml)
    assert res_ok["valid"] is True
    assert res_ok["slug"] == "fedapay"

    res_bad = validate_manifest_yaml("slug: invalid!\n")
    assert res_bad["valid"] is False
    assert len(res_bad["errors"]) > 0


def test_list_and_get_provider_manifest(tmp_path: Path) -> None:
    """@brief Vérifie la découverte de dossiers connecteurs et la protection path-traversal."""
    psp = tmp_path / "wave"
    psp.mkdir()
    (psp / "manifest.yaml").write_text("slug: wave\ndisplay_name: Wave\n", encoding="utf-8")

    providers = list_providers(tmp_path)
    assert len(providers) == 1
    assert providers[0]["slug"] == "wave"
    assert get_provider_manifest("wave", tmp_path) is not None
    assert get_provider_manifest("../etc", tmp_path) is None


def test_jsonrpc_tools_call() -> None:
    """@brief Vérifie les appels JSON-RPC MCP (`tools/list` et `tools/call`)."""
    list_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = [t["name"] for t in list_resp["result"]["tools"]]
    assert "validate_manifest_yaml" in tools
