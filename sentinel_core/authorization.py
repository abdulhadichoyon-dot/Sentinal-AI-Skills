"""Fail-closed validation for local, owner-authorized Sentinel scopes.

A scope file is an owner attestation, not cryptographic proof of identity or ownership.
The CLI additionally requires an explicit human confirmation flag before local analysis.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
import json

ALLOWED_METHODS = {
    "source_review", "static_analysis", "local_fixture_tests",
    "owner_report_import", "passive_telemetry_review",
}


def _parse_time(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def load_scope(path: str | Path) -> dict[str, Any]:
    scope_path = Path(path)
    try:
        data = json.loads(scope_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read authorization scope: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Authorization scope must be a JSON object")
    required = ("scope_id", "asset_id", "owner", "authorizer", "methods", "valid_from", "valid_until", "evidence_ref", "asset_root", "in_scope_paths")
    missing = [key for key in required if key not in data]
    if missing:
        raise ValueError("Authorization scope missing: " + ", ".join(missing))
    for key in ("scope_id", "asset_id", "owner", "authorizer", "evidence_ref"):
        if not isinstance(data[key], str) or not data[key].strip():
            raise ValueError(f"{key} must be a non-empty string")
    if data["evidence_ref"].strip().lower() in {"todo", "tbd", "none", "unknown", "example", "replace_with_real_owner_approval_reference"} or data["evidence_ref"].strip().lower().startswith("replace_with_") or data["evidence_ref"].strip().lower().startswith("placeholder"):
        raise ValueError("evidence_ref must identify the owner's actual authorization record")
    methods = data["methods"]
    if not isinstance(methods, list) or not methods or any(not isinstance(m, str) or m not in ALLOWED_METHODS for m in methods):
        raise ValueError("methods must be a non-empty list of supported defensive methods")
    allowed = data["in_scope_paths"]
    if not isinstance(allowed, list) or not allowed or any(not isinstance(p, str) or not p.strip() for p in allowed):
        raise ValueError("in_scope_paths must explicitly list at least one path")
    exclusions = data.get("exclusions", [])
    if not isinstance(exclusions, list) or any(not isinstance(p, str) or not p.strip() for p in exclusions):
        raise ValueError("exclusions must be a list of non-empty relative paths")
    for label, paths in (("in_scope_paths", allowed), ("exclusions", exclusions)):
        for raw in paths:
            posix = PurePosixPath(raw.replace("\\", "/"))
            windows = PureWindowsPath(raw)
            if posix.is_absolute() or windows.is_absolute() or windows.drive or ".." in posix.parts or ".." in windows.parts or "\x00" in raw:
                raise ValueError(f"{label} entries must be safe relative paths without parent traversal")
    if not isinstance(data["asset_root"], str) or not data["asset_root"].strip():
        raise ValueError("asset_root must be a non-empty absolute local directory path")
    start = _parse_time(data["valid_from"], "valid_from")
    end = _parse_time(data["valid_until"], "valid_until")
    if end <= start:
        raise ValueError("valid_until must be later than valid_from")
    now = datetime.now(timezone.utc)
    if not start <= now < end:
        raise ValueError("authorization is not currently valid")
    root_input = Path(data["asset_root"]).expanduser()
    if not root_input.is_absolute():
        raise ValueError("asset_root must be an absolute local directory path")
    root = root_input.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("asset_root must resolve to an existing directory")
    data["_resolved_asset_root"] = str(root)
    data["_scope_file"] = str(scope_path.resolve())
    return data


def is_path_authorized(scope: dict[str, Any], candidate: Path) -> bool:
    """Return true only when candidate is under an explicitly allowed scope path."""
    root = Path(scope["_resolved_asset_root"])
    try:
        resolved = candidate.resolve(strict=True)
        rel = resolved.relative_to(root)
    except (OSError, ValueError):
        return False
    rel_posix = rel.as_posix() or "."
    allowed = scope["in_scope_paths"]
    exclusions = scope.get("exclusions", [])

    def matches(prefixes: list[str], value: str) -> bool:
        for raw in prefixes:
            item = Path(raw.replace("\\", "/"))
            if item.is_absolute() or ".." in item.parts:
                continue
            prefix = item.as_posix().rstrip("/") or "."
            if prefix == "." or value == prefix or value.startswith(prefix + "/"):
                return True
        return False

    return matches(allowed, rel_posix) and not matches(exclusions, rel_posix)
