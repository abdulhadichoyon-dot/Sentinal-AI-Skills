"""Scope-gated wrapper around the vendored Cloudflare audit prompts and validators."""
from __future__ import annotations
from pathlib import Path
from typing import Any, Protocol
import json
import tempfile

from .authorization import load_scope
from .cloudflare_validation import validate_cloudflare_coverage_ledger, validate_cloudflare_findings
from adapters.cloudflare_to_sentinel import cloudflare_to_sentinel, cloudflare_ledger_to_sentinel


class ExternallySandboxedRunner(Protocol):
    """Runner contract implemented by an external OS sandbox supervisor.

    The receipt is evidence from a supervisor outside Sentinel's Python process;
    a plain callable is deliberately rejected because it cannot prove isolation.
    """
    sandbox_receipt: dict[str, Any]
    def run(self, *, scope: dict[str, Any], target_root: Path) -> dict[str, Any]: ...


_REQUIRED_SANDBOX_CHECKS = {
    "os_enforced", "network_isolated", "unprivileged", "no_host_sockets",
    "no_credentials", "resource_limits", "read_only_target", "scratch_only",
    "cleanup_guaranteed",
}


def _verified_sandbox_runner(runner: Any) -> bool:
    if callable(runner) or not callable(getattr(runner, "run", None)):
        return False
    receipt = getattr(runner, "sandbox_receipt", None)
    if not isinstance(receipt, dict):
        return False
    if receipt.get("verification_method") != "external-supervisor":
        return False
    if not isinstance(receipt.get("supervisor_id"), str) or not receipt["supervisor_id"].strip():
        return False
    if not isinstance(receipt.get("signature"), str) or not receipt["signature"].strip():
        return False
    return all(receipt.get(key) is True for key in _REQUIRED_SANDBOX_CHECKS)


def _load_scope(scope_json: str | Path | dict[str, Any]) -> dict[str, Any]:
    if not isinstance(scope_json, dict):
        return load_scope(scope_json)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(scope_json, handle)
        scope_path = handle.name
    try:
        return load_scope(scope_path)
    finally:
        Path(scope_path).unlink(missing_ok=True)


def run_cloudflare_audit(scope_json: str | Path | dict[str, Any], target_root: str | Path, *, runner: ExternallySandboxedRunner | None = None) -> dict[str, Any]:
    """Validate scope, then dispatch only through an externally verified sandbox.

    In-process callables and environment-variable attestations are rejected. The
    external supervisor must provide a signed receipt and distinct Cloudflare and
    Sentinel ledger artifacts are emitted because the upstream ledger is an array
    while Sentinel's canonical ledger is an object.
    """
    scope = _load_scope(scope_json)
    if not ({"source_review", "static_analysis"} & set(scope.get("methods", []))):
        raise ValueError("Cloudflare audit requires source_review or static_analysis authorization")
    target = Path(target_root).resolve(strict=True)
    if target != Path(scope["_resolved_asset_root"]):
        raise ValueError("target_root must exactly match the authorized asset_root")
    if runner is None:
        return {"status": "blocked", "reason": "An external OS sandbox supervisor is required before target execution", "scope_id": scope["scope_id"], "target_root": str(target)}
    if not _verified_sandbox_runner(runner):
        return {"status": "blocked", "reason": "Runner lacks a signed external-supervisor OS isolation receipt", "scope_id": scope["scope_id"], "target_root": str(target)}

    output = runner.run(scope=scope, target_root=target)
    if not isinstance(output, dict):
        raise ValueError("sandbox runner must return an object")
    required = ("findings", "coverage_ledger", "report", "source_ref", "verification_records")
    missing = [key for key in required if key not in output]
    if missing:
        return {"status": "incomplete", "reason": "runner omitted required artifacts", "missing_artifacts": missing, "scope_id": scope["scope_id"], "target_root": str(target), "artifacts": {key: output[key] for key in output if key in {"findings", "coverage_ledger", "report"}}}
    if not isinstance(output["report"], str) or not output["report"].strip():
        return {"status": "incomplete", "reason": "REPORT.md must be non-empty text", "scope_id": scope["scope_id"], "target_root": str(target)}
    findings = output["findings"]
    ledger = output["coverage_ledger"]
    errors = validate_cloudflare_findings(findings) + validate_cloudflare_coverage_ledger(ledger)
    if errors:
        return {"status": "incomplete", "reason": "Cloudflare artifact validation failed", "validation_errors": errors[:20], "scope_id": scope["scope_id"], "target_root": str(target), "artifacts": {"findings.json": findings, "cloudflare-coverage-ledger.json": ledger, "REPORT.md": output["report"]}}
    records = output["verification_records"]
    if not isinstance(records, dict):
        return {"status": "incomplete", "reason": "verification_records must be an object keyed by Cloudflare fingerprint", "scope_id": scope["scope_id"], "target_root": str(target)}
    try:
        sentinel_findings = [cloudflare_to_sentinel(item, asset_id=scope["asset_id"], source_ref=output["source_ref"], verification=records.get(item["fingerprint"])) for item in findings]
        sentinel_ledger = cloudflare_ledger_to_sentinel(ledger, run_id=scope["scope_id"])
    except ValueError as exc:
        return {"status": "incomplete", "reason": str(exc), "scope_id": scope["scope_id"], "target_root": str(target)}
    return {
        "status": "completed", "scope_id": scope["scope_id"], "target_root": str(target),
        "findings": findings, "sentinel_findings": sentinel_findings,
        "cloudflare_coverage_ledger": ledger, "coverage_ledger": sentinel_ledger,
        "report": output["report"],
        "artifacts": {"findings.json": findings, "cloudflare-coverage-ledger.json": ledger, "coverage-ledger.json": sentinel_ledger, "REPORT.md": output["report"]},
    }
