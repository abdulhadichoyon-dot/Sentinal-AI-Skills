"""Translate one Cloudflare-shaped finding into Sentinel's canonical record."""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
from typing import Any

def cloudflare_to_sentinel(finding: dict[str, Any], *, asset_id: str, source_ref: str) -> dict[str, Any]:
    verdict = finding.get("verdict")
    if verdict not in {"confirmed", "needs_validation", "rejected"}: raise ValueError("unsupported Cloudflare verdict")
    fingerprint = hashlib.sha256(str(finding["fingerprint"]).encode()).hexdigest()
    evidence = [{"kind": "source", "description": item.get("description", "Cloudflare evidence"), "source_ref": source_ref, "redacted": True} for item in finding.get("evidence", [])]
    record = {"id": f"cf-{fingerprint[:16]}", "fingerprint": fingerprint, "title": finding["title"], "summary": finding.get("description", ""), "status": verdict, "verdict": verdict, "confidence": "high" if verdict == "confirmed" else "medium", "asset_id": asset_id, "source_ref": source_ref, "evidence": evidence, "created_at": datetime.now(timezone.utc).isoformat(), "tool_provenance": {"tool_id": "cloudflare-security-audit", "rule_id": finding["fingerprint"]}, "validator": {"independent": True, "validator_id": "cloudflare-fresh-verifier"} if verdict == "confirmed" else None, "remediation_ref": None}
    if verdict == "confirmed": record["severity"] = finding.get("severity", {}).get("overall_severity", "informational")
    return record
