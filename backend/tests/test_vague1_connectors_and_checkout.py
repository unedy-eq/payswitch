"""@brief Point d'entrée pytest exécutant les suites de contrat Vague 1 (`fedapay`, `cinetpay`, `kkiapay`)."""

from __future__ import annotations

from app.connectors.cinetpay.tests.test_contract import (
    test_cinetpay_create_payment_get_status_and_refund_false,
    test_cinetpay_manifest_and_oss_contract,
    test_cinetpay_quota_codes_642_807_808_809_vs_641_600_exclusions,
    test_cinetpay_rejects_invalid_xof_and_xaf_amounts_before_network,
    test_cinetpay_test_connection_probes_payment_check,
    test_cinetpay_webhook_x_token_16_fields_security,
    test_cinetpay_webhooks_route_forces_server_verification_via_payment_check,
)
from app.connectors.fedapay.tests.test_contract import (
    test_fedapay_get_payment_status_mapping,
    test_fedapay_manifest_and_full_contract_with_two_step_create,
    test_fedapay_mode_normalization_sandbox_and_live,
    test_fedapay_quota_rejection_vs_standard_http_errors,
    test_fedapay_refund_returns_false_without_network_call,
    test_fedapay_webhook_signature_anti_replay_and_tamper_rejection,
)
from app.connectors.kkiapay.tests.test_contract import (
    test_kkiapay_create_payment_generates_signed_checkout_without_private_keys,
    test_kkiapay_get_payment_status_and_refund_revert,
    test_kkiapay_manifest_and_oss_contract,
    test_kkiapay_test_connection_status_codes,
    test_kkiapay_webhook_secret_and_merchant_reference_resolution,
)

__all__ = [
    "test_cinetpay_create_payment_get_status_and_refund_false",
    "test_cinetpay_manifest_and_oss_contract",
    "test_cinetpay_quota_codes_642_807_808_809_vs_641_600_exclusions",
    "test_cinetpay_rejects_invalid_xof_and_xaf_amounts_before_network",
    "test_cinetpay_test_connection_probes_payment_check",
    "test_cinetpay_webhook_x_token_16_fields_security",
    "test_cinetpay_webhooks_route_forces_server_verification_via_payment_check",
    "test_fedapay_get_payment_status_mapping",
    "test_fedapay_manifest_and_full_contract_with_two_step_create",
    "test_fedapay_mode_normalization_sandbox_and_live",
    "test_fedapay_quota_rejection_vs_standard_http_errors",
    "test_fedapay_refund_returns_false_without_network_call",
    "test_fedapay_webhook_signature_anti_replay_and_tamper_rejection",
    "test_kkiapay_create_payment_generates_signed_checkout_without_private_keys",
    "test_kkiapay_get_payment_status_and_refund_revert",
    "test_kkiapay_manifest_and_oss_contract",
    "test_kkiapay_test_connection_status_codes",
    "test_kkiapay_webhook_secret_and_merchant_reference_resolution",
]
