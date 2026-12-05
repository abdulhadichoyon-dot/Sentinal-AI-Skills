"""Deterministic coverage ledger helpers with no implicit not-applicable claims."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Iterable

DOMAINS = [
    "web-application", "api", "mobile", "desktop-software", "database-storage",
    "cloud", "network", "containers-orchestration", "os-server", "ai-llm", "iot",
    "ot-industrial", "cryptography-key-management", "identity-access-management",
    "software-supply-chain", "security-operations", "data-privacy",
    "governance-risk-compliance", "business-continuity-resilience", "physical-environmental",
]


def build_coverage_ledger(
    run_id: str,
    applicable_domains: Iterable[str],
    covered_domains: Iterable[str] = (),
    reason: str = "Not assessed by this run profile",
    not_applicable_reasons: dict[str, str] | None = None,
) -> dict:
    """Build all 20 domain rows. A domain is N/A only with an explicit reason."""
    applicable = set(applicable_domains)
    covered = set(covered_domains)
    not_applicable = not_applicable_reasons or {}
    unknown = (applicable | covered | set(not_applicable)) - set(DOMAINS)
    if unknown:
        raise ValueError("Unknown domains: " + ", ".join(sorted(unknown)))
    if not covered.issubset(applicable):
        raise ValueError("Covered domains must also be declared applicable")
    if any(not isinstance(value, str) or not value.strip() for value in not_applicable.values()):
        raise ValueError("Every not-applicable domain needs a non-empty owner-reviewed reason")
    units = []
    for domain in DOMAINS:
        if domain in not_applicable:
            state, why = "not_applicable", not_applicable[domain]
        elif domain in covered:
            state, why = "covered", "Completed by an explicitly recorded check; attach evidence references before claiming assurance"
        elif domain in applicable:
            state, why = "deferred", reason
        else:
            state, why = "deferred", "Applicability has not been evaluated for this asset"
        units.append({
            "unit_id": f"{run_id}:{domain}",
            "domain": domain,
            "component": "domain-level coverage summary",
            "state": state,
            "reason": why,
            "owner": None,
            "evidence_refs": [],
        })
    return {"run_id": run_id, "generated_at": datetime.now(timezone.utc).isoformat(), "units": units}
