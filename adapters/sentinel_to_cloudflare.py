"""Translate Sentinel findings into contract-valid Cloudflare findings."""
from __future__ import annotations
from typing import Any

from sentinel_core.cloudflare_validation import validate_cloudflare_findings


def _trace_and_evidence(finding: dict[str, Any], details: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    evidence: list[dict[str, Any]] = []
    for item in finding.get("evidence", []):
        path = item.get("path")
        line = item.get("start_line")
        if not isinstance(path, str) or not path.strip() or not isinstance(line, int) or line < 1:
            continue
        evidence.append({"file": path, "line": line, "description": "Sentinel source-location evidence."})
    if not evidence:
        raise ValueError("Sentinel finding needs at least one source-location evidence item for Cloudflare export")
    supplied_trace = details.get("trace")
    if supplied_trace is not None:
        if not isinstance(supplied_trace, list) or not supplied_trace:
            raise ValueError("Cloudflare export trace must be a non-empty ordered list")
        trace = supplied_trace
    elif len(evidence) == 1:
        item = evidence[0]
        trace = [{"kind": "sink", "file": item["file"], "line": item["line"], "scope": finding["title"], "description": "Sentinel source-location evidence."}]
    else:
        raise ValueError("multiple Sentinel evidence locations require an ordered Cloudflare trace in details")
    return trace, evidence


def sentinel_to_cloudflare(finding: dict[str, Any], *, details: dict[str, Any] | None = None) -> dict[str, Any]:
    details = details or {}
    verdict = finding.get("verdict") or finding.get("status")
    if verdict not in {"confirmed", "needs_validation", "rejected"}:
        raise ValueError("Sentinel finding has no audit verdict")
    trace, evidence = _trace_and_evidence(finding, details)
    result: dict[str, Any] = {
        "verdict": verdict,
        "fingerprint": finding["fingerprint"],
        "title": finding["title"],
        "description": finding.get("summary", ""),
        "trace": trace,
        "evidence": evidence,
    }
    if verdict == "confirmed":
        required = ("root_cause", "intended_behavior", "execution", "remediation", "severity", "confidence", "conditions")
        missing = [key for key in required if key not in details]
        if missing:
            raise ValueError("confirmed Cloudflare export requires details: " + ", ".join(missing))
        result.update({key: details[key] for key in required})
        execution = result["execution"]
        if not isinstance(execution, dict) or not execution.get("payloads") or not execution.get("observed_result"):
            raise ValueError("confirmed Cloudflare export requires execution payloads and observed_result")
    elif verdict == "needs_validation":
        for key in ("claimed_root_cause", "blockers"):
            if key not in details:
                raise ValueError(f"needs_validation Cloudflare export requires details: {key}")
        result["claimed_root_cause"] = details["claimed_root_cause"]
        result["blockers"] = details["blockers"]
        result["validation_plan"] = details.get("validation_plan", {"local": "Use the approved Sentinel validation plan."})
    else:
        for key in ("claimed_root_cause", "reason"):
            if key not in details:
                raise ValueError(f"rejected Cloudflare export requires details: {key}")
        result["claimed_root_cause"] = details["claimed_root_cause"]
        result["reason"] = details["reason"]
    errors = validate_cloudflare_findings([result])
    if errors:
        raise ValueError("Sentinel-to-Cloudflare conversion failed: " + "; ".join(errors))
    return result
