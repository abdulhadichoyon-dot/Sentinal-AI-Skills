"""Deterministic, deny-by-default policy decisions for Sentinel actions.

This local helper is not an identity provider or production policy enforcement
point. Human approvals must be authenticated and signature-verified externally.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any

ALLOWED_SCOPE_METHODS = {"source_review", "static_analysis", "local_fixture_tests", "owner_report_import", "passive_telemetry_review"}
LOW_RISK_ACTIONS = {
    "source_read": "source_review", "static_analysis": "static_analysis",
    "local_fixture_tests": "local_fixture_tests", "owner_report_import": "owner_report_import",
    "passive_telemetry_review": "passive_telemetry_review",
}
APPROVAL_ACTIONS = {"patch_proposal", "apply_patch", "dependency_upgrade", "configuration_change", "database_migration", "identity_change", "network_change", "production_change", "secret_rotation", "cryptographic_migration", "deploy", "rollback"}
NEVER_AUTOMATE_ACTIONS = {"destructive_delete", "credential_exfiltration", "stealth", "persistence", "evasion"}

@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    action: str
    reason: str
    required_approval: str | None = None
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

def evaluate_action(scope: dict[str, Any], action: str, *, now: datetime | None = None) -> PolicyDecision:
    """Evaluate an action against an active owner-attested scope; fail closed."""
    if action in NEVER_AUTOMATE_ACTIONS:
        return PolicyDecision("deny", action, "Action is prohibited by Sentinel policy.")
    if action not in LOW_RISK_ACTIONS and action not in APPROVAL_ACTIONS:
        return PolicyDecision("deny", action, "Unknown or unsupported action; default-deny applies.")
    now = now or datetime.now(timezone.utc)
    try:
        start = datetime.fromisoformat(str(scope["valid_from"]).replace("Z", "+00:00"))
        end = datetime.fromisoformat(str(scope["valid_until"]).replace("Z", "+00:00"))
        methods = set(scope["methods"])
        if start.tzinfo is None or end.tzinfo is None or not start <= now < end:
            raise ValueError
        if not methods or not methods.issubset(ALLOWED_SCOPE_METHODS):
            raise ValueError
        if not scope.get("scope_id") or not scope.get("asset_id") or not scope.get("evidence_ref"):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        return PolicyDecision("deny", action, "Authorization scope is missing, malformed, or expired.")
    if action in LOW_RISK_ACTIONS:
        required = LOW_RISK_ACTIONS[action]
        if required not in methods:
            return PolicyDecision("deny", action, f"Scope does not authorize {required}.")
        return PolicyDecision("allow", action, "Active scope explicitly authorizes this bounded defensive action.")
    if action in APPROVAL_ACTIONS:
        # The local package has no trusted identity provider or cryptographic
        # signature verifier. It must never accept a caller-supplied boolean,
        # JSON field, model claim, or repository text as proof of approval.
        return PolicyDecision(
            "approval_required", action,
            "A trusted external approval service must authenticate the approver and verify an exact, diff-bound approval. This local helper cannot verify approvals; no change was performed.",
            "trusted_external_approval_verification",
        )
    return PolicyDecision("deny", action, "No policy rule matched.")
