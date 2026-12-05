"""Scope-gated wrapper around the vendored Cloudflare audit prompts and validators."""
from __future__ import annotations
from pathlib import Path
from typing import Any, Callable
import os
from .authorization import load_scope
from .cloudflare_validation import validate_cloudflare_coverage_ledger, validate_cloudflare_findings
from adapters.cloudflare_to_sentinel import cloudflare_to_sentinel

def _sandbox_attested() -> bool:
    return os.environ.get("SENTINEL_OS_SANDBOX_ATTESTED") == "1" and os.environ.get("SENTINEL_SANDBOX_NETWORK", "none") == "none"

def run_cloudflare_audit(scope_json: str | Path | dict[str, Any], target_root: str | Path, *, runner: Callable[..., dict[str, Any]] | None = None) -> dict[str, Any]:
    """Validate scope, then run only an explicitly supplied sandboxed runner.

    The vendored upstream is prompt/schema material, not an executable scanner. No target
    code is run by this wrapper unless the caller supplies a runner and the OS sandbox
    attestation is present.
    """
    if isinstance(scope_json, dict):
        import tempfile, json
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(scope_json, handle); scope_path = handle.name
        try: scope = load_scope(scope_path)
        finally: Path(scope_path).unlink(missing_ok=True)
    else: scope = load_scope(scope_json)
    target = Path(target_root).resolve(strict=True)
    if target != Path(scope["_resolved_asset_root"]): raise ValueError("target_root must exactly match the authorized asset_root")
    if runner is None or not _sandbox_attested():
        return {"status": "blocked", "reason": "OS-enforced sandbox attestation is required before target execution", "scope_id": scope["scope_id"], "target_root": str(target), "findings": [], "coverage_ledger": [], "report": "Audit not started; scope was valid but execution was fail-closed."}
    output = runner(scope=scope, target_root=target)
    if not isinstance(output, dict): raise ValueError("engine runner must return an object")
    findings = output.get("findings", [])
    ledger = output.get("coverage_ledger", [])
    errors = validate_cloudflare_findings(findings) + validate_cloudflare_coverage_ledger(ledger)
    if errors: raise ValueError("Cloudflare output validation failed: " + "; ".join(errors[:10]))
    sentinel_findings = [cloudflare_to_sentinel(item, asset_id=scope["asset_id"], source_ref=output.get("source_ref", "unknown")) for item in findings]
    return {"status": "completed", "scope_id": scope["scope_id"], "target_root": str(target), "findings": findings, "sentinel_findings": sentinel_findings, "coverage_ledger": ledger, "report": output.get("report", ""), "artifacts": {"findings.json": findings, "coverage-ledger.json": ledger, "REPORT.md": output.get("report", "")}}
