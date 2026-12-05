"""Scope-gated wrapper around the vendored Cloudflare audit prompts and validators."""
from __future__ import annotations
from pathlib import Path
from typing import Any, Protocol
import json
import tempfile

from .authorization import load_scope
from .cloudflare_validation import validate_cloudflare_coverage_ledger, validate_cloudflare_findings
from adapters.cloudflare_to_sentinel import cloudflare_to_sentinel, cloudflare_ledger_to_sentinel


class ReceiptVerifier(Protocol):
    verifier_id: str
    def verify(self, receipt: dict[str, Any]) -> bool: ...


class IndependentVerifier(Protocol):
    verifier_id: str
    def verify(self, fingerprint: str, finding: dict[str, Any]) -> dict[str, Any]: ...


class ExternallySandboxedRunner(Protocol):
    sandbox_receipt: dict[str, Any]
    def run(self, *, scope: dict[str, Any], target_root: Path) -> dict[str, Any]: ...


_REQUIRED_SANDBOX_CHECKS = {
    "os_enforced", "network_isolated", "unprivileged", "no_host_sockets",
    "no_credentials", "resource_limits", "read_only_target", "scratch_only",
    "cleanup_guaranteed",
}


def _verified_sandbox_runner(runner: Any, receipt_verifier: Any, scope: dict[str, Any], target: Path) -> bool:
    if callable(runner) or not callable(getattr(runner, "run", None)):
        return False
    receipt = getattr(runner, "sandbox_receipt", None)
    if not isinstance(receipt, dict):
        return False
    if not callable(getattr(receipt_verifier, "verify", None)):
        return False
    if not isinstance(getattr(receipt_verifier, "verifier_id", None), str) or not receipt_verifier.verifier_id.strip():
        return False
    if receipt.get("verification_method") != "external-supervisor":
        return False
    if not isinstance(receipt.get("supervisor_id"), str) or not receipt["supervisor_id"].strip():
        return False
    if not isinstance(receipt.get("worker_id"), str) or not receipt["worker_id"].strip():
        return False
    if not isinstance(receipt.get("launch_id"), str) or not receipt["launch_id"].strip():
        return False
    if receipt.get("scope_id") != scope["scope_id"] or receipt.get("asset_id") != scope["asset_id"]:
        return False
    if receipt.get("target_root") != str(target):
        return False
    if getattr(runner, "worker_id", None) != receipt["worker_id"] or getattr(runner, "launch_id", None) != receipt["launch_id"]:
        return False
    if not all(receipt.get(key) is True for key in _REQUIRED_SANDBOX_CHECKS):
        return False
    try:
        return receipt_verifier.verify(receipt) is True
    except Exception:
        return False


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


def _incomplete(scope: dict[str, Any], target: Path, reason: str, **extra: Any) -> dict[str, Any]:
    return {"status": "incomplete", "reason": reason, "scope_id": scope["scope_id"], "target_root": str(target), **extra}


def run_cloudflare_audit(
    scope_json: str | Path | dict[str, Any], target_root: str | Path, *,
    runner: ExternallySandboxedRunner | None = None,
    receipt_verifier: ReceiptVerifier | None = None,
    independent_verifier: IndependentVerifier | None = None,
) -> dict[str, Any]:
    """Validate scope, authenticate sandbox isolation, and use a separate verifier.

    Runner output is never accepted as proof of its own sandbox or verification.
    Those claims must be checked by independently configured trust services.
    """
    scope = _load_scope(scope_json)
    if not ({"source_review", "static_analysis"} & set(scope.get("methods", []))):
        raise ValueError("Cloudflare audit requires source_review or static_analysis authorization")
    target = Path(target_root).resolve(strict=True)
    if target != Path(scope["_resolved_asset_root"]):
        raise ValueError("target_root must exactly match the authorized asset_root")
    if runner is None or receipt_verifier is None:
        return {"status": "blocked", "reason": "An authenticated external OS sandbox verifier is required before target execution", "scope_id": scope["scope_id"], "target_root": str(target)}
    if not _verified_sandbox_runner(runner, receipt_verifier, scope, target):
        return {"status": "blocked", "reason": "Runner receipt failed authenticated external-supervisor verification", "scope_id": scope["scope_id"], "target_root": str(target)}
    if independent_verifier is not None and independent_verifier is runner:
        return _incomplete(scope, target, "sandbox runner cannot also be the independent verifier")

    output = runner.run(scope=scope, target_root=target)
    if not isinstance(output, dict):
        raise ValueError("sandbox runner must return an object")
    required = ("findings", "coverage_ledger", "report", "source_ref")
    missing = [key for key in required if key not in output]
    if missing:
        return _incomplete(scope, target, "runner omitted required artifacts", missing_artifacts=missing, artifacts={key: output[key] for key in output if key in {"findings", "coverage_ledger", "report"}})
    if not isinstance(output["report"], str) or not output["report"].strip():
        return _incomplete(scope, target, "REPORT.md must be non-empty text")
    findings = output["findings"]
    ledger = output["coverage_ledger"]
    errors = validate_cloudflare_findings(findings) + validate_cloudflare_coverage_ledger(ledger)
    if errors:
        return _incomplete(scope, target, "Cloudflare artifact validation failed", validation_errors=errors[:20], artifacts={"findings.json": findings, "cloudflare-coverage-ledger.json": ledger, "REPORT.md": output["report"]})
    confirmed = [item for item in findings if item.get("verdict") == "confirmed"]
    if confirmed and independent_verifier is None:
        return _incomplete(scope, target, "confirmed findings require a separate independent verifier")
    if independent_verifier is not None and (not callable(getattr(independent_verifier, "verify", None)) or not isinstance(getattr(independent_verifier, "verifier_id", None), str) or not independent_verifier.verifier_id.strip()):
        return _incomplete(scope, target, "independent verifier trust configuration is invalid")
    verification: dict[str, Any] = {}
    try:
        for item in confirmed:
            record = independent_verifier.verify(item["fingerprint"], item)
            if (not isinstance(record, dict) or record.get("independent") is not True
                    or record.get("decision") != "confirmed"
                    or record.get("validator_id") != independent_verifier.verifier_id):
                return _incomplete(scope, target, "independent verifier returned unverifiable provenance")
            verification[item["fingerprint"]] = record
        sentinel_findings = [cloudflare_to_sentinel(item, asset_id=scope["asset_id"], source_ref=output["source_ref"], verification=verification.get(item["fingerprint"])) for item in findings]
        final_dispositions = {item["fingerprint"] for item in findings}
        sentinel_ledger = cloudflare_ledger_to_sentinel(
            ledger, run_id=scope["scope_id"], final_dispositions=final_dispositions,
        )
    except Exception as exc:
        return _incomplete(scope, target, str(exc))
    artifacts = {"findings.json": findings, "cloudflare-coverage-ledger.json": ledger, "coverage-ledger.json": sentinel_ledger, "REPORT.md": output["report"]}
    unresolved_candidates = [item for item in ledger if item.get("status") == "candidate" and item.get("unresolved")]
    upstream_incomplete = output.get("run_status") in {"incomplete", "blocked"} or bool(unresolved_candidates)
    result = {
        "status": "incomplete" if upstream_incomplete else "completed", "scope_id": scope["scope_id"], "target_root": str(target),
        "findings": findings, "sentinel_findings": sentinel_findings,
        "cloudflare_coverage_ledger": ledger, "coverage_ledger": sentinel_ledger,
        "report": output["report"], "artifacts": artifacts,
    }
    if upstream_incomplete:
        result["reason"] = output.get("incomplete_reason", "unresolved candidate coverage remains")
    return result
