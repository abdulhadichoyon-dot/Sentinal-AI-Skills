"""Translate Sentinel's canonical finding into a Cloudflare-shaped record."""
from __future__ import annotations
from typing import Any

def sentinel_to_cloudflare(finding: dict[str, Any]) -> dict[str, Any]:
    verdict = finding.get("verdict") or finding.get("status")
    if verdict not in {"confirmed", "needs_validation", "rejected"}: raise ValueError("Sentinel finding has no audit verdict")
    result: dict[str, Any] = {"verdict": verdict, "fingerprint": finding["fingerprint"], "title": finding["title"], "description": finding.get("summary", ""), "trace": [], "evidence": []}
    if verdict == "confirmed": result.update({"root_cause": finding.get("summary", ""), "intended_behavior": "The stated security property is enforced.", "conditions": [], "execution": {"attacker_perspective": "See Sentinel evidence.", "payloads": [], "instructions": ["Use the approved local validation procedure."], "observed_result": finding.get("summary", "")}, "remediation": {"strategy": "See Sentinel remediation record."}, "severity": {"likelihood": {"score": finding.get("severity", "informational"), "reason": "Mapped from Sentinel confirmed record."}, "impact": {"score": finding.get("severity", "informational"), "reason": "Mapped from Sentinel confirmed record."}, "overall_severity": finding.get("severity", "informational")}, "confidence": {"score": finding.get("confidence", "high"), "reason": "Mapped from Sentinel independent validation."}})
    elif verdict == "needs_validation": result.update({"claimed_root_cause": finding.get("summary", ""), "blockers": ["Sentinel record requires the approval/validation evidence recorded in its report."], "validation_plan": {"local": "Run the approved local validation plan."}})
    else: result["reason"] = finding.get("summary", "Rejected by Sentinel independent validation.")
    return result
