"""@brief Point d'entrée pytest exécutant la suite de contrat du gabarit `_template`."""

from __future__ import annotations

from app.connectors._template.tests.test_contract import (
    test_template_connector_full_contract_with_respx,
    test_template_connector_rejects_malicious_provider_references,
    test_template_connector_test_connection_returns_false_on_401,
    test_template_directory_is_ignored_by_registry_discovery,
)

__all__ = [
    "test_template_connector_full_contract_with_respx",
    "test_template_connector_rejects_malicious_provider_references",
    "test_template_connector_test_connection_returns_false_on_401",
    "test_template_directory_is_ignored_by_registry_discovery",
]
