"""Generate a conservative Markdown report from Sentinel's local audit JSON."""
from __future__ import annotations
from pathlib import Path
from typing import Any
from .safeio import write_new_text


def render_markdown(result: dict[str, Any]) -> str:
    meta = result["run_metadata"]
    summary = result["summary"]
    lines = [
        "# Sentinel AI Local Security Review",
        "",
        "> This is a read-only heuristic source review, not a penetration test or a guarantee of security.",
        "",
        "## Run metadata",
        f"- Run: `{meta['run_id']}`",
        f"- Asset: `{meta['asset_id']}`",
        f"- Source ref: `{meta['source_ref']}`",
        f"- Status: `{meta['run_status']}`",
        f"- Execution: `{meta['execution_policy']}`",
        "",
        "## Summary",
        f"- Text files reviewed: **{summary['files_reviewed']}**",
        f"- Sensitive files not opened: **{summary['sensitive_files_not_opened']}**",
        f"- Files skipped due to size, encoding or read errors: **{summary['files_skipped']}**",
        f"- Unconfirmed candidates: **{summary['candidate_count']}**",
        "",
        "## Candidate review leads",
    ]
    findings = result.get("findings", [])
    if not findings:
        lines += ["No heuristic patterns matched. This does not establish that the asset is secure.", ""]
    else:
        for item in findings:
            ev = item.get("evidence", [{}])[0]
            location = ev.get("path", "unknown path")
            if ev.get("start_line"):
                location += f":{ev['start_line']}"
            lines += [
                f"### {item['title']}",
                f"- Status: `{item['status']}`; confidence: `{item['confidence']}`; domain: `{item.get('domain', 'unclassified')}`",
                f"- Location: `{location}`",
                f"- Rule: `{item.get('tool_provenance', {}).get('rule_id', 'unknown')}`",
                item.get("summary", ""),
                "",
            ]
    lines += ["## Coverage and limitations", "- The ledger intentionally leaves assessed domains deferred; heuristic matching is not domain-level verification."]
    for item in meta.get("limitations", []):
        lines.append(f"- {item}")
    lines += ["", "## Required next steps", "1. Have an independent reviewer inspect each candidate in context.", "2. Run approved, pinned scanners in a properly isolated environment if available.", "3. Add domain-specific tests and record evidence for every covered control.", "4. Only propose remediation after human review; independently verify any patch.", ""]
    return "\n".join(lines)


def write_report(result: dict[str, Any], path: str | Path) -> None:
    write_new_text(path, render_markdown(result))
