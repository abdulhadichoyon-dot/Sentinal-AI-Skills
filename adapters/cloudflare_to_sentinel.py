"""Translate verified Cloudflare artifacts into Sentinel records without importing raw prose."""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
from typing import Any

from sentinel_core.validate import validate_findings

VERDICTS = {"confirmed", "needs_validation", "rejected"}


def _source_evidence(item: dict[str, Any], source_ref: str) -> dict[str, Any]:
    """Retain location metadata, never runner-controlled evidence prose."""
    path = item.get("file")
    line = item.get("line")
    if not isinstance(path, str) or not path.strip() or not isinstance(line, int) or line < 1:
        raise ValueError("Cloudflare evidence requires a non-empty file and positive line")
    return {
        "kind": "source_location",
        "description": "Cloudflare source evidence imported; original prose withheld pending Sentinel review.",
        "source_ref": source_ref,
        "path": path,
        "start_line": line,
        "end_line": line,
        "redacted": True,
    }


def cloudflare_to_sentinel(
    finding: dict[str, Any], *, asset_id: str, source_ref: str,
    verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    verdict = finding.get("verdict")
    if verdict not in VERDICTS:
        raise ValueError("unsupported Cloudflare verdict")
    if verdict == "confirmed":
        if (not isinstance(verification, dict) or verification.get("independent") is not True
                or verification.get("decision") != "confirmed"
                or not isinstance(verification.get("validator_id"), str)
                or not verification["validator_id"].strip()):
            raise ValueError("confirmed Cloudflare findings require an independent verification record")
    fingerprint = hashlib.sha256(str(finding["fingerprint"]).encode()).hexdigest()
    evidence = [_source_evidence(item, source_ref) for item in finding.get("evidence", [])]
    record = {
        "id": f"cf-{fingerprint[:16]}",
        "fingerprint": fingerprint,
        "title": finding["title"],
        "summary": finding.get("description", ""),
        "status": verdict,
        "verdict": verdict,
        "confidence": "high" if verdict == "confirmed" else "medium",
        "asset_id": asset_id,
        "source_ref": source_ref,
        "evidence": evidence,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tool_provenance": {"tool_id": "cloudflare-security-audit", "rule_id": finding["fingerprint"]},
        "validator": verification if verdict == "confirmed" else None,
        "remediation_ref": None,
    }
    if verdict == "confirmed":
        record["severity"] = finding["severity"]["overall_severity"]
    errors = validate_findings([record])
    if errors:
        raise ValueError("Cloudflare-to-Sentinel conversion failed: " + "; ".join(errors))
    return record


def cloudflare_ledger_to_sentinel(
    ledger: list[dict[str, Any]], *, run_id: str,
    final_dispositions: set[str] | None = None,
) -> dict[str, Any]:
    """Convert the upstream array ledger into Sentinel's canonical object ledger."""
    units = []
    for item in ledger:
        unresolved = item.get("unresolved", [])
        if item["status"] == "candidate" and unresolved:
            state = "partial"
        elif item["status"] == "candidate":
            fingerprints = set(item.get("result_fingerprints", []))
            resolved = (
                not unresolved and bool(fingerprints)
                and final_dispositions is not None
                and fingerprints.issubset(final_dispositions)
                and isinstance(item.get("agent_id"), str) and bool(item["agent_id"].strip())
                and isinstance(item.get("reviewed_paths"), list) and bool(item["reviewed_paths"])
                and isinstance(item.get("local_checks"), list) and bool(item["local_checks"])
            )
            state = "covered" if resolved else "partial"
        elif item["status"] == "covered":
            state = "covered"
        else:
            state = item["status"]
        units.append({
            "unit_id": item["coverage_id"],
            "domain": item["attack_class"],
            "component": item["subsystem"],
            "trust_boundary": item["boundary"],
            "control_family": item["attack_class"],
            "state": state,
            "reason": "; ".join(unresolved) or (
                "Candidate fully resolved by final finding dispositions."
                if item["status"] == "candidate" and state == "covered"
                else "Candidate requires independent validation."
                if item["status"] == "candidate"
                else "Cloudflare coverage unit imported."
            ),
            "owner": item.get("agent_id"),
            "evidence_refs": item.get("reviewed_paths", []),
        })
    return {"run_id": run_id, "generated_at": datetime.now(timezone.utc).isoformat(), "units": units}
