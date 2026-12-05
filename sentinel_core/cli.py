from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from .authorization import load_scope
from .local_audit import audit_local
from .report import write_report
from .validate import validate_package, validate_findings
from .imports import import_json_report
from .artifacts import create_receipt, verify_receipt
from .doctor import inspect_environment
from .policy import evaluate_action
from .runbook import run_local_assessment
from .safeio import write_new_text


def _ensure_outputs_outside_target(target: str | Path, output: str | Path, report: str | Path) -> None:
    root = Path(target).resolve(strict=True)
    out = Path(output).expanduser().resolve(strict=False)
    rep = Path(report).expanduser().resolve(strict=False)
    if out == rep:
        raise ValueError("JSON output and Markdown report must use different paths")
    for label, raw, candidate in (("JSON output", Path(output).expanduser(), out), ("Markdown report", Path(report).expanduser(), rep)):
        if candidate == root or root in candidate.parents:
            raise ValueError(f"{label} must be outside the authorized source tree to prevent accidental overwrite")
        if raw.exists() or raw.is_symlink():
            raise ValueError(f"{label} already exists; choose a new output path. Sentinel never overwrites output files.")


def _ensure_output_outside_target(target: str | Path, output: str | Path) -> None:
    root = Path(target).resolve(strict=True)
    raw = Path(output).expanduser()
    candidate = raw.resolve(strict=False)
    if candidate == root or root in candidate.parents:
        raise ValueError("Output must be outside the authorized source tree")
    if raw.exists() or raw.is_symlink():
        raise ValueError("Output already exists; choose a new output path. Sentinel never overwrites output files.")


def main() -> int:
    parser = argparse.ArgumentParser(prog="sentinel-ai", description="Sentinel defensive security skill utilities")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("validate-package", help="validate the Sentinel package structure and metadata")
    p.add_argument("path", nargs="?", default=".")

    f = sub.add_parser("validate-findings", help="validate a findings JSON file")
    f.add_argument("json_file")

    i = sub.add_parser("import-report", help="normalize an owner-provided scanner JSON report; never runs a scanner")
    i.add_argument("tool", choices=["semgrep", "gitleaks", "osv-scanner", "trivy", "checkov"])
    i.add_argument("json_file")
    i.add_argument("--asset-id", required=True)
    i.add_argument("--source-ref", required=True)
    i.add_argument("--output", default="sentinel-imported-findings.json")

    r = sub.add_parser("artifact-receipt", help="create a SHA-256 integrity receipt (not a digital signature)")
    r.add_argument("artifact")
    r.add_argument("--type", required=True, dest="artifact_type")
    r.add_argument("--source-ref", required=True)
    r.add_argument("--output", default="sentinel-artifact-receipt.json")

    v = sub.add_parser("verify-receipt", help="verify artifact bytes against a receipt")
    v.add_argument("artifact")
    v.add_argument("receipt")

    s = sub.add_parser("validate-scope", help="check a local authorization scope record")
    s.add_argument("scope_file")

    d = sub.add_parser("doctor", help="inventory supported security tools without executing them")
    d.add_argument("--output", help="optional JSON output path")

    q = sub.add_parser("policy-check", help="evaluate a defensive action against an owner-attested scope")
    q.add_argument("scope_file")
    q.add_argument("action")

    a = sub.add_parser("audit-local", help="run safe, offline, read-only heuristic checks on an authorized local source tree")
    a.add_argument("target")
    a.add_argument("--scope", required=True, dest="scope_file")
    a.add_argument("--source-ref", required=True, help="exact commit or immutable source snapshot reference")
    a.add_argument("--output", default="sentinel-audit.json")
    a.add_argument("--report", default="sentinel-audit-report.md")
    a.add_argument("--confirm-authorized", action="store_true", help="attest that you own the asset or have explicit permission")

    ar = sub.add_parser("assess-local", help="run the bounded offline assessment workflow and produce a coverage ledger")
    ar.add_argument("target")
    ar.add_argument("--scope", required=True, dest="scope_file")
    ar.add_argument("--source-ref", required=True)
    ar.add_argument("--domains", help="comma-separated domain IDs; defaults to all 20")
    ar.add_argument("--output", default="sentinel-assessment.json")
    ar.add_argument("--confirm-authorized", action="store_true")

    args = parser.parse_args()
    if args.cmd == "validate-package":
        errors = validate_package(args.path)
    elif args.cmd == "validate-findings":
        data = json.loads(Path(args.json_file).read_text(encoding="utf-8"))
        errors = validate_findings(data if isinstance(data, list) else [data])
    elif args.cmd == "import-report":
        try:
            findings = import_json_report(args.json_file, args.tool, args.asset_id, args.source_ref)
            write_new_text(args.output, json.dumps(findings, indent=2, ensure_ascii=False) + "\n")
            print(f"Imported {len(findings)} unconfirmed candidate(s) from {args.tool}; no scanner was executed.")
            print(f"Output: {args.output}")
            return 0
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    elif args.cmd == "artifact-receipt":
        try:
            receipt = create_receipt(args.artifact, args.artifact_type, args.source_ref)
            write_new_text(args.output, json.dumps(receipt, indent=2) + "\n")
            print(f"SHA-256 integrity receipt written: {args.output} (unsigned)")
            return 0
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    elif args.cmd == "verify-receipt":
        try:
            receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
            valid = verify_receipt(args.artifact, receipt)
            print("Artifact digest matches receipt." if valid else "Artifact digest mismatch or invalid receipt.")
            return 0 if valid else 1
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    elif args.cmd == "doctor":
        result = inspect_environment()
        rendered = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            try:
                write_new_text(args.output, rendered + "\n")
            except OSError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            print(f"Capability inventory written: {args.output}")
        else:
            print(rendered)
        return 0
    elif args.cmd == "policy-check":
        try:
            scope = load_scope(args.scope_file)
            decision = evaluate_action(scope, args.action)
            print(json.dumps(decision.to_dict(), indent=2))
            return 0 if decision.decision == "allow" else 2
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    elif args.cmd == "validate-scope":
        try:
            scope = load_scope(args.scope_file)
            print(f"Scope structure and time window valid: {scope['scope_id']}")
            print("Reminder: this is an owner attestation, not cryptographic proof of ownership or approver identity.")
            return 0
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    elif args.cmd == "assess-local":
        if not args.confirm_authorized:
            print("ERROR: pass --confirm-authorized only when you own this asset or have explicit permission.", file=sys.stderr)
            return 2
        try:
            scope = load_scope(args.scope_file)
            _ensure_output_outside_target(args.target, args.output)
            domains = [item.strip() for item in args.domains.split(",") if item.strip()] if args.domains else None
            result = run_local_assessment(args.target, scope, args.source_ref, domains)
            write_new_text(args.output, json.dumps(result, indent=2, ensure_ascii=False) + "\n")
            print(f"Assessment complete: {result['local_review']['summary']['candidate_count']} unconfirmed candidate(s)")
            print(f"JSON: {args.output}")
            print("Coverage is explicitly deferred; no scanner binaries or network operations were executed.")
            return 0
        except (ValueError, PermissionError, OSError, RuntimeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    else:
        if not args.confirm_authorized:
            print("ERROR: pass --confirm-authorized only when you own this asset or have explicit permission.", file=sys.stderr)
            return 2
        try:
            scope = load_scope(args.scope_file)
            _ensure_outputs_outside_target(args.target, args.output, args.report)
            result = audit_local(args.target, scope, args.source_ref)
            write_new_text(args.output, json.dumps(result, indent=2, ensure_ascii=False) + "\n")
            write_report(result, args.report)
            print(f"Local review complete: {result['summary']['candidate_count']} unconfirmed candidate(s)")
            print(f"JSON: {args.output}\nReport: {args.report}")
            print("No commands were executed and no network requests were made.")
            return 0
        except (ValueError, PermissionError, OSError, RuntimeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if errors:
        print("\n".join("ERROR: " + e for e in errors), file=sys.stderr)
        return 1
    print("Validation passed. This is a structure/record check, not proof of security.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
