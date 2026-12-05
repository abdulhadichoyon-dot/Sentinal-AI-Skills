"""Node-free structural checks for vendored Cloudflare audit artifacts."""
from __future__ import annotations
import re
from typing import Any

VERDICTS = {"confirmed", "needs_validation", "rejected"}
LEDGER_STATUSES = {"planned", "not_applicable", "out_of_scope", "in_progress", "covered", "candidate", "blocked", "deferred"}
FP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$")
REQUIRED_FINDING = {"verdict", "fingerprint", "title", "description", "trace", "evidence"}
REQUIRED_LEDGER = {"coverage_id", "canonical_refs", "surface", "boundary", "subsystem", "attack_class", "starting_paths", "ordinary_attack_class_block", "selected_companion_blocks", "excluded_blocks", "prior_status", "attempts", "wave", "status", "agent_id", "reviewed_paths", "local_checks", "result_fingerprints", "unresolved"}


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _safe_relative_path(value: Any) -> bool:
    if not _text(value) or value != value.strip() or "\\" in value or ":" in value or value.startswith(("/", "~")):
        return False
    return all(part not in {"", ".", ".."} and not part.endswith((" ", ".")) for part in value.split("/"))


def _trace(items: Any) -> bool:
    required = {"kind", "file", "line", "scope", "description"}
    return isinstance(items, list) and bool(items) and all(
        isinstance(x, dict) and set(x) == required and _safe_relative_path(x.get("file"))
        and isinstance(x.get("line"), int) and x["line"] > 0
        and _text(x.get("scope")) and _text(x.get("description")) for x in items
    )


def _evidence(items: Any) -> bool:
    required = {"file", "line", "description"}
    return isinstance(items, list) and bool(items) and all(
        isinstance(x, dict) and set(x) == required and _safe_relative_path(x.get("file"))
        and isinstance(x.get("line"), int) and x["line"] > 0 and _text(x.get("description")) for x in items
    )


def _conditions(items: Any) -> bool:
    allowed = {"authentication_level", "authorization_role", "user_interaction", "system_configuration", "network_routing", "environmental_dependency", "data_state", "timing_dependency", "third_party_dependency"}
    if not isinstance(items, list):
        return False
    seen = set()
    for item in items:
        if (
            not isinstance(item, dict)
            or set(item) != {"kind", "description"}
            or not isinstance(item.get("kind"), str)
            or item["kind"] not in allowed
            or not _text(item.get("description"))
        ):
            return False
        key = (item["kind"], item["description"])
        if key in seen:
            return False
        seen.add(key)
    return True


def _ordered_trace(items: Any) -> bool:
    if not _trace(items):
        return False
    allowed = {"entrypoint", "propagation", "sink"}
    if any(item.get("kind") not in allowed for item in items):
        return False
    if len(items) > 1 and (items[0]["kind"] != "entrypoint" or items[-1]["kind"] != "sink"):
        return False
    if len(items) > 2 and any(item["kind"] != "propagation" for item in items[1:-1]):
        return False
    if len(items) == 1 and items[0]["kind"] == "propagation":
        return False
    if len(items) != len({tuple(sorted(item.items())) for item in items}):
        return False
    return True


def validate_cloudflare_findings(findings: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(findings, list):
        return ["findings must be a list"]
    previous = None
    seen = set()
    for i, item in enumerate(findings):
        p = f"findings[{i}]"
        if not isinstance(item, dict):
            errors.append(f"{p}: must be an object")
            continue
        errors += [f"{p}: missing {key}" for key in sorted(REQUIRED_FINDING - item.keys())]
        verdict = item.get("verdict")
        if verdict not in VERDICTS:
            errors.append(f"{p}.verdict: invalid verdict")
        fp = item.get("fingerprint")
        if not _text(fp) or not FP.fullmatch(fp):
            errors.append(f"{p}.fingerprint: invalid fingerprint")
        elif fp in seen:
            errors.append(f"{p}.fingerprint: duplicate fingerprint")
        else:
            seen.add(fp)
            if previous is not None and fp < previous:
                errors.append(f"{p}.fingerprint: findings must be sorted lexicographically")
            previous = fp
        for key in ("title", "description"):
            if not _text(item.get(key)):
                errors.append(f"{p}.{key}: required visible text")
        if not _ordered_trace(item.get("trace")):
            errors.append(f"{p}.trace: invalid trace")
        if not _evidence(item.get("evidence")):
            errors.append(f"{p}.evidence: invalid evidence")
        if verdict == "confirmed":
            for key in ("root_cause", "intended_behavior", "execution", "remediation", "severity", "confidence"):
                if key not in item:
                    errors.append(f"{p}: confirmed finding missing {key}")
            execution = item.get("execution")
            if not isinstance(execution, dict) or not execution.get("payloads") or not _text(execution.get("observed_result")):
                errors.append(f"{p}.execution: payloads and observed_result are required")
            if not _conditions(item.get("conditions")):
                errors.append(f"{p}.conditions: required array of condition objects")
        elif verdict == "needs_validation":
            if not _text(item.get("claimed_root_cause")):
                errors.append(f"{p}.claimed_root_cause: required")
            if not isinstance(item.get("blockers"), list) or not item["blockers"] or any(not _text(x) for x in item["blockers"]):
                errors.append(f"{p}.blockers: required")
            plan = item.get("validation_plan")
            if not isinstance(plan, dict) or not any(_text(plan.get(k)) for k in ("local", "deployment")):
                errors.append(f"{p}.validation_plan: local or deployment plan is required")
        elif verdict == "rejected":
            if not _text(item.get("claimed_root_cause")):
                errors.append(f"{p}.claimed_root_cause: required")
            if not _text(item.get("reason")):
                errors.append(f"{p}.reason: required")
    return errors


def validate_cloudflare_coverage_ledger(ledger: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(ledger, list):
        return ["coverage ledger must be a list"]
    previous = None
    seen = set()
    for i, unit in enumerate(ledger):
        p = f"ledger[{i}]"
        if not isinstance(unit, dict):
            errors.append(f"{p}: must be an object")
            continue
        errors += [f"{p}: missing {key}" for key in sorted(REQUIRED_LEDGER - unit.keys())]
        cid = unit.get("coverage_id")
        if not _text(cid):
            errors.append(f"{p}.coverage_id: required")
        elif cid in seen:
            errors.append(f"{p}.coverage_id: duplicate")
        else:
            seen.add(cid)
            if previous is not None and cid < previous:
                errors.append(f"{p}.coverage_id: units must be sorted lexicographically")
            previous = cid
        if unit.get("status") not in LEDGER_STATUSES:
            errors.append(f"{p}.status: invalid status")
        refs = unit.get("canonical_refs")
        if not isinstance(refs, dict) or not all(_text(refs.get(k)) for k in ("surface", "boundary", "subsystem", "attack_class")):
            errors.append(f"{p}.canonical_refs: invalid references")
        status = unit.get("status")
        if status in {"covered", "candidate"}:
            if not _text(unit.get("agent_id")):
                errors.append(f"{p}.agent_id: {status} unit requires an owner")
            if not isinstance(unit.get("reviewed_paths"), list) or not unit["reviewed_paths"]:
                errors.append(f"{p}.reviewed_paths: {status} unit requires reviewed paths")
            if not isinstance(unit.get("local_checks"), list) or not unit["local_checks"]:
                errors.append(f"{p}.local_checks: {status} unit requires checks")
    return errors
