"""Deterministic local assessment orchestration without scanner execution."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .coverage import build_coverage_ledger, DOMAINS
from .local_audit import audit_local
from .policy import evaluate_action

def run_local_assessment(target: str | Path, scope: dict[str, Any], source_ref: str,
                         applicable_domains: list[str] | None = None) -> dict[str, Any]:
    decision = evaluate_action(scope, "source_read")
    if decision.decision != "allow":
        raise PermissionError(decision.reason)
    root = Path(target).resolve(strict=True)
    if root != Path(scope["_resolved_asset_root"]).resolve(strict=True):
        raise PermissionError("Target root must exactly match the authorized asset_root.")
    domains = applicable_domains or list(DOMAINS)
    if not domains or any(domain not in DOMAINS for domain in domains):
        raise ValueError("Assessment domains must be a non-empty list of known domains.")
    audit = audit_local(root, scope, source_ref)
    ledger = build_coverage_ledger(
        run_id=audit["run_metadata"]["run_id"], applicable_domains=domains, covered_domains=[],
        reason="No complete domain-specific scanner and independent validator is configured in this release.",
    )
    return {
        "engine_version": "1.0.1", "run_id": audit["run_metadata"]["run_id"], "asset_id": scope["asset_id"],
        "source_ref": source_ref, "completed_at": datetime.now(timezone.utc).isoformat(),
        "authorization": {"scope_id": scope["scope_id"], "decision": decision.to_dict()},
        "local_review": audit, "coverage_ledger": ledger,
        "limitations": ["Heuristic local source review only.", "Findings are unconfirmed candidates.",
                        "No scanner binaries, network requests, shell commands, patches or production changes were executed."],
    }
