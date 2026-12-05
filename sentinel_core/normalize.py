"""Conservative JSON finding normalization. Does not execute scanners or verify vulnerabilities."""
from __future__ import annotations
import hashlib, json, re
from datetime import datetime, timezone
from typing import Any

SECRET_PATTERNS = [
    re.compile(r'(?i)(api[_-]?key|token|secret|password|passwd|authorization)\s*([:=])\s*["\']?([^\s,;"\']+)', re.I),
    re.compile(r'(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}'),
    re.compile(r'(?i)(AKIA[0-9A-Z]{16})'),
]

def redact_text(value: str) -> str:
    """Redact common secret-like strings. This is defense in depth, not a DLP guarantee."""
    result = value
    result = SECRET_PATTERNS[0].sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", result)
    result = SECRET_PATTERNS[1].sub("Bearer [REDACTED]", result)
    result = SECRET_PATTERNS[2].sub("[REDACTED_ACCESS_KEY]", result)
    return result

def stable_fingerprint(asset_id: str, source_ref: str, rule_id: str, path: str, line: int | None, title: str) -> str:
    parts = [asset_id, source_ref, rule_id, path, str(line or 0), title.strip().lower()]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()

def _as_int(value: Any) -> int | None:
    try:
        n = int(value)
        return n if n > 0 else None
    except (TypeError, ValueError):
        return None

def _candidate(asset_id: str, source_ref: str, tool_id: str, rule_id: str, title: str, path: str = "", line: Any = None, description: str = "") -> dict:
    line_num = _as_int(line)
    safe_title = redact_text(str(title or "Unlabeled scanner candidate"))[:240]
    safe_description = redact_text(str(description or ""))[:1500]
    return {
        "id": "cand-" + stable_fingerprint(asset_id, source_ref, rule_id or tool_id, path, line_num, safe_title)[:16],
        "fingerprint": stable_fingerprint(asset_id, source_ref, rule_id or tool_id, path, line_num, safe_title),
        "title": safe_title,
        "summary": safe_description,
        "status": "candidate",
        "confidence": "low",
        "asset_id": asset_id,
        "source_ref": source_ref,
        "domain": "unclassified",
        "evidence": [{"kind": "tool_report", "description": safe_description or f"Imported from {tool_id} ({rule_id})", "source_ref": source_ref, "path": redact_text(path), "start_line": line_num, "end_line": line_num, "artifact_digest": None, "redacted": True}],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tool_provenance": {"tool_id": tool_id, "rule_id": rule_id}
    }

def normalize_semgrep(payload: Any, asset_id: str, source_ref: str) -> list[dict]:
    results = payload.get("results", []) if isinstance(payload, dict) else []
    out = []
    for row in results if isinstance(results, list) else []:
        if not isinstance(row, dict): continue
        extra = row.get("extra") if isinstance(row.get("extra"), dict) else {}
        start = row.get("start") if isinstance(row.get("start"), dict) else {}
        out.append(_candidate(asset_id, source_ref, "semgrep", str(row.get("check_id", "")), extra.get("message", row.get("check_id", "Semgrep finding")), str(row.get("path", "")), start.get("line"), extra.get("message", "")))
    return out

def normalize_gitleaks(payload: Any, asset_id: str, source_ref: str) -> list[dict]:
    rows = payload if isinstance(payload, list) else payload.get("findings", []) if isinstance(payload, dict) else []
    out=[]
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict): continue
        # Deliberately ignore Secret, Match, AuthorEmail and all credential-bearing fields.
        rule = str(row.get("RuleID", row.get("rule_id", "secret-pattern")))
        path = str(row.get("File", row.get("file", "")))
        line = row.get("StartLine", row.get("start_line"))
        out.append(_candidate(asset_id, source_ref, "gitleaks", rule, "Potential secret exposure", path, line, "Secret-like pattern detected; value intentionally omitted. Do not test the credential."))
    return out

def normalize_osv(payload: Any, asset_id: str, source_ref: str) -> list[dict]:
    results = payload.get("results", []) if isinstance(payload, dict) else []
    out=[]
    for package_result in results if isinstance(results, list) else []:
        if not isinstance(package_result, dict): continue
        source = package_result.get("source", {}) if isinstance(package_result.get("source"), dict) else {}
        path = str(source.get("path", ""))
        for pkg in package_result.get("packages", []) if isinstance(package_result.get("packages", []), list) else []:
            if not isinstance(pkg, dict): continue
            package = pkg.get("package", {}) if isinstance(pkg.get("package"), dict) else {}
            name = str(package.get("name", "dependency")); version = str(package.get("version", "unknown"))
            for vuln in pkg.get("vulnerabilities", []) if isinstance(pkg.get("vulnerabilities", []), list) else []:
                if isinstance(vuln, dict):
                    vid = str(vuln.get("id", "OSV-unknown"))
                    out.append(_candidate(asset_id, source_ref, "osv-scanner", vid, f"Dependency advisory {vid}: {name}@{version}", path, None, "Imported dependency advisory. Verify affected range and fix version against pinned database metadata."))
    return out

def normalize_trivy(payload: Any, asset_id: str, source_ref: str) -> list[dict]:
    rows = payload.get("Results", []) if isinstance(payload, dict) else []
    out=[]
    for result in rows if isinstance(rows, list) else []:
        if not isinstance(result, dict): continue
        target = str(result.get("Target", ""))
        for vuln in result.get("Vulnerabilities", []) if isinstance(result.get("Vulnerabilities", []), list) else []:
            if isinstance(vuln, dict):
                vid = str(vuln.get("VulnerabilityID", "TRIVY-unknown")); pkg = str(vuln.get("PkgName", "package")); version = str(vuln.get("InstalledVersion", "unknown"))
                out.append(_candidate(asset_id, source_ref, "trivy", vid, f"Dependency advisory {vid}: {pkg}@{version}", target, None, "Imported Trivy report; verify affected range and database freshness."))
        for mis in result.get("Misconfigurations", []) if isinstance(result.get("Misconfigurations", []), list) else []:
            if isinstance(mis, dict):
                mid = str(mis.get("ID", "TRIVY-MISCONFIG")); title = str(mis.get("Title", mid)); av = mis.get("CauseMetadata", {})
                path = str(av.get("Resource", target)) if isinstance(av, dict) else target
                out.append(_candidate(asset_id, source_ref, "trivy", mid, title, path, None, str(mis.get("Description", ""))))
    return out

def normalize_checkov(payload: Any, asset_id: str, source_ref: str) -> list[dict]:
    results = payload.get("results", {}) if isinstance(payload, dict) else {}
    failed = results.get("failed_checks", []) if isinstance(results, dict) else []
    out=[]
    for row in failed if isinstance(failed, list) else []:
        if isinstance(row, dict):
            cid = str(row.get("check_id", "CHECKOV")); title = str(row.get("check_name", cid)); path = str(row.get("file_path", "")); line = row.get("file_line_range", [None])
            line = line[0] if isinstance(line, list) and line else None
            out.append(_candidate(asset_id, source_ref, "checkov", cid, title, path, line, str(row.get("description", ""))))
    return out
