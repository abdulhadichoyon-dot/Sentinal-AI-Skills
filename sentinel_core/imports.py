"""Bounded, import-only parsing of owner-provided scanner JSON reports."""
from __future__ import annotations
import json
from pathlib import Path
from .adapters import import_report
from .validate import validate_findings

MAX_REPORT_BYTES = 10 * 1024 * 1024


def import_json_report(path: str | Path, tool_id: str, asset_id: str, source_ref: str) -> list[dict]:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ValueError("Report must be a regular non-symlink file")
    if p.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError(f"Report exceeds {MAX_REPORT_BYTES} byte limit")
    try:
        payload = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot parse scanner JSON report: {exc}") from exc
    findings = import_report(tool_id, payload, asset_id, source_ref)
    errors = validate_findings(findings)
    if errors:
        raise ValueError("Normalized findings failed validation: " + "; ".join(errors))
    return findings
