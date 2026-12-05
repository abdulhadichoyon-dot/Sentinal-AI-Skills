"""Read-only, offline heuristic source review. Emits candidates, never confirmed findings."""
from __future__ import annotations

import hashlib
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .authorization import is_path_authorized
from .coverage import DOMAINS, build_coverage_ledger
from .normalize import stable_fingerprint
from .validate import validate_findings

MAX_FILES = 5000
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 50_000_000
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv",
    "__pycache__", ".next", "dist", "build", "coverage", "target",
}
TEXT_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go",
    ".rs", ".php", ".rb", ".cs", ".swift", ".kt", ".html", ".htm", ".css",
    ".scss", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".xml", ".sql", ".sh", ".env.example", ".properties", ".gradle", ".dockerfile",
}

# These patterns are intentionally conservative. A match is a review lead, not proof.
RULES = [
    ("SNTL-SECRET-001", "Potential hard-coded secret", "Potential credential-like assignment; value is never retained.", "software-supply-chain", re.compile(r"""(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|client[_-]?secret|private[_-]?key|secret[_-]?key|password|passwd|secret)\b\s*[:=]\s*['\\\"]?(?!\$\{|\{\{|process\.env|os\.environ|os\.getenv|secrets\.)[A-Za-z0-9_./+=-]{8,}""")),
    ("SNTL-TLS-001", "TLS certificate verification disabled", "A TLS verification bypass pattern was found; verify the exact client and environment.", "cryptography-key-management", re.compile(r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|insecureSkipVerify\s*:\s*true)")),
    ("SNTL-TLS-002", "Legacy TLS protocol setting", "A legacy TLS protocol setting may weaken transport security; confirm effective runtime configuration.", "cryptography-key-management", re.compile(r"(?i)(?:TLSv1(?:\.0|\.1)\b|PROTOCOL_TLSv1(?:_1)?\b)")),
    ("SNTL-CORS-001", "Wildcard CORS origin", "A wildcard cross-origin policy pattern was found; verify whether credentials or sensitive endpoints are involved.", "web-application", re.compile(r"(?i)(?:Access-Control-Allow-Origin\s*[:=]\s*['\"]?\*|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])")),
    ("SNTL-DEBUG-001", "Debug mode may be enabled", "A hard-coded debug mode pattern was found; determine whether it can reach a deployed environment.", "web-application", re.compile(r"(?i)(?:debug\s*=\s*True|DEBUG\s*=\s*['\"]?(?:true|1)['\"]?)")),
    ("SNTL-CODE-001", "Dynamic code execution primitive", "A dynamic execution primitive was found; review whether untrusted input can reach it.", "web-application", re.compile(r"(?<![A-Za-z0-9_])(?:eval|exec)\s*\(")),
    ("SNTL-PROC-001", "Shell-enabled process invocation", "A shell-enabled process invocation pattern was found; review command construction and input provenance.", "web-application", re.compile(r"(?i)shell\s*=\s*True")),
    ("SNTL-CRYPTO-001", "Legacy hash primitive", "A legacy hash primitive appears in source; determine whether it is used for integrity or authentication rather than non-security compatibility.", "cryptography-key-management", re.compile(r"(?i)(?:hashlib\.(?:md5|sha1)\s*\(|CryptoJS\.(?:MD5|SHA1)\s*\()")),
    ("SNTL-JWT-001", "JWT signature verification may be disabled", "A JWT decode option appears to disable signature verification; inspect the exact library version and trust boundary.", "identity-access-management", re.compile(r"(?i)(?:verify_signature\s*[:=]\s*False|['\"]verify_signature['\"]\s*:\s*False|algorithms\s*[:=]\s*\[\s*['\"]none['\"]\s*\])")),
    ("SNTL-COOKIE-001", "Cookie security attribute may be disabled", "A cookie security attribute appears disabled; confirm the emitted Set-Cookie header and deployment behavior.", "web-application", re.compile(r"(?i)(?:httponly|http_only|secure)\s*[:=]\s*False")),
    ("SNTL-IAM-001", "Wildcard permission pattern", "A broad wildcard permission appears in configuration; review the principal, action and resource context.", "identity-access-management", re.compile(r"(?i)(?:['\"]Action['\"]\s*:\s*['\"]\*['\"]|actions?\s*:\s*\[\s*['\"]\*['\"]\s*\])")),
    ("SNTL-CLOUD-001", "Public cloud access policy pattern", "A public-principal or wildcard policy pattern was found; verify effective resource policy and compensating controls.", "cloud", re.compile(r"(?i)(?:Principal\s*:\s*['\"]\*['\"]|allUsers|allAuthenticatedUsers)")),
    ("SNTL-CONTAINER-001", "Privileged container configuration", "A privileged container setting may expand host impact; review the runtime and workload necessity.", "containers-orchestration", re.compile(r"(?i)privileged\s*:\s*true")),
    ("SNTL-CONTAINER-002", "Container configured as root", "A container image or workload may run as root; inspect the effective user and required capabilities.", "containers-orchestration", re.compile(r"(?i)(?:^\s*USER\s+root\s*$|runAsUser\s*:\s*0\b)")),
    ("SNTL-CONTAINER-003", "Host path mount configuration", "A hostPath mount creates a host/container boundary; verify path necessity and read/write restrictions.", "containers-orchestration", re.compile(r"(?i)hostPath\s*:")),
    ("SNTL-CONTAINER-004", "Floating container image tag", "A floating latest tag reduces deployment reproducibility; prefer a reviewed immutable digest.", "containers-orchestration", re.compile(r"(?i)image\s*:\s*[^\s#]+:latest\b")),
    ("SNTL-NET-001", "Plain HTTP endpoint reference", "A plain HTTP URL appears in source; check whether it carries credentials or sensitive data and whether TLS is required.", "network", re.compile(r"(?i)https?://(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s'\"]+")),
]


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iter_files(root: Path, scope: dict[str, Any]):
    count = 0
    total = 0
    scope_file = Path(scope.get("_scope_file", "")).resolve() if scope.get("_scope_file") else None
    for base, dirs, files in os.walk(root, followlinks=False):
        base_path = Path(base)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (base_path / d).is_symlink())
        for name in sorted(files):
            path = base_path / name
            if path.is_symlink() or (scope_file is not None and path.resolve() == scope_file) or not is_path_authorized(scope, path):
                continue
            if count >= MAX_FILES:
                raise RuntimeError("Local audit resource limit reached; remaining paths are deferred")
            count += 1
            # Exclude common secret-bearing files from content parsing. Their presence is reported by name only.
            lowered = name.lower()
            secret_named = (
                lowered in {".env", ".env.local", ".env.production", ".env.development", "id_rsa", "id_ed25519", "credentials.json", "secrets.json", "secret.json", "service-account.json", "service_account.json"}
                or (lowered.startswith((".env.", "secrets.", "secret.", "credentials.", "service-account-", "service_account_")) and lowered != ".env.example")
                or path.suffix.lower() in {".pem", ".key", ".p12", ".pfx", ".p8", ".pk8", ".jks", ".keystore", ".kdbx"}
            )
            if secret_named:
                yield path, None, "sensitive-file-presence"
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES and name.lower() not in {".env.example", "dockerfile", "makefile", "gemfile", "procfile"}:
                continue
            try:
                before = path.stat(follow_symlinks=False)
            except OSError:
                yield path, None, "unreadable-file"
                continue
            if not stat.S_ISREG(before.st_mode):
                yield path, None, "non-regular-file"
                continue
            if before.st_size > MAX_FILE_BYTES:
                yield path, None, "oversized-file"
                continue
            if before.st_size == 0:
                continue
            if total >= MAX_TOTAL_BYTES:
                raise RuntimeError("Local audit total-byte limit reached; remaining paths are deferred")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                fd = os.open(path, flags)
                with os.fdopen(fd, "rb") as handle:
                    opened = os.fstat(handle.fileno())
                    if not stat.S_ISREG(opened.st_mode):
                        yield path, None, "non-regular-file"
                        continue
                    data = handle.read(min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total) + 1)
                    after = os.fstat(handle.fileno())
                if len(data) > MAX_FILE_BYTES:
                    yield path, None, "oversized-file"
                    continue
                if len(data) > MAX_TOTAL_BYTES - total:
                    raise RuntimeError("Local audit total-byte limit reached; remaining paths are deferred")
                if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or len(data) != after.st_size:
                    yield path, None, "file-changed-during-read"
                    continue
                text = data.decode("utf-8")
            except OSError:
                yield path, None, "unreadable-file"
                continue
            except UnicodeDecodeError:
                yield path, None, "non-utf8-file"
                continue
            total += len(data)
            yield path, (text, data), None


def audit_local(root: str | Path, scope: dict[str, Any], source_ref: str) -> dict[str, Any]:
    root = Path(root).resolve(strict=True)
    if root != Path(scope["_resolved_asset_root"]):
        raise ValueError("Target path must exactly match the asset_root in the authorization scope")
    if not ("source_review" in scope["methods"] or "static_analysis" in scope["methods"]):
        raise PermissionError("Scope does not authorize source review or static analysis")
    if not source_ref or not source_ref.strip():
        raise ValueError("source_ref must identify the exact commit or source snapshot")

    findings: list[dict[str, Any]] = []
    files_reviewed = 0
    skipped_sensitive = 0
    skipped_files = 0
    warnings: list[str] = []
    try:
        file_iter = _iter_files(root, scope)
        for path, payload, marker in file_iter:
            rel = path.relative_to(root).as_posix()
            if marker in {"unreadable-file", "oversized-file", "non-utf8-file", "non-regular-file", "file-changed-during-read"}:
                skipped_files += 1
                warnings.append(f"Skipped {rel}: {marker}")
                continue
            if marker == "sensitive-file-presence":
                skipped_sensitive += 1
                rule_id = "SNTL-SECRET-FILE-001"
                title = "Sensitive file present in scoped source tree"
                summary = "A sensitive filename is present. File contents were deliberately not opened or retained; verify ignore rules and repository history through owner-approved processes."
                findings.append(_make_candidate(scope["asset_id"], source_ref, rule_id, title, summary, rel, None, None, "software-supply-chain"))
                continue
            assert payload is not None
            text, raw = payload
            files_reviewed += 1
            digest = _digest(raw)
            for line_number, line in enumerate(text.splitlines(), start=1):
                if len(line) > 20_000:
                    continue
                for rule_id, title, summary, domain, pattern in RULES:
                    if pattern.search(line):
                        # No source snippet, token, or matched value is written to the finding.
                        findings.append(_make_candidate(scope["asset_id"], source_ref, rule_id, title, summary, rel, line_number, digest, domain))
    except RuntimeError as exc:
        warnings.append(str(exc))

    # Stable de-duplication: a rule/path/line is one review lead per source ref.
    unique = {}
    for finding in findings:
        unique[finding["fingerprint"]] = finding
    findings = list(unique.values())
    validation_errors = validate_findings(findings)
    if validation_errors:
        raise RuntimeError("Internal finding validation failed: " + "; ".join(validation_errors))

    run_id = "run-" + hashlib.sha256((scope["scope_id"] + source_ref).encode()).hexdigest()[:16]
    ledger = build_coverage_ledger(run_id, applicable_domains=[], covered_domains=[], reason="This local heuristic profile did not independently verify the domain")
    # Even domains with source matches are not marked covered; heuristic scanning is not full domain verification.
    return {
        "run_metadata": {
            "run_id": run_id,
            "asset_id": scope["asset_id"],
            "scope_id": scope["scope_id"],
            "source_ref": source_ref,
            "profile": "quick",
            "execution_policy": "offline-read-only-source-analysis",
            "run_status": "completed",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "tool_versions": {"sentinel-local-heuristics": "1.0.1"},
            "limitations": [
                "Heuristic source review only; no target execution, network access, browser testing, runtime validation, or external scanning occurred.",
                "All matches are unconfirmed candidates with low confidence and no severity.",
                "Sensitive key and environment files were not opened; their presence is reported by path only.",
                "Coverage ledger records only profile limitations; no domain is fully verified by this check.",
            ] + warnings,
        },
        "summary": {"files_reviewed": files_reviewed, "sensitive_files_not_opened": skipped_sensitive, "files_skipped": skipped_files, "candidate_count": len(findings), "warnings": warnings},
        "findings": findings,
        "coverage_ledger": ledger,
    }


def _make_candidate(asset_id: str, source_ref: str, rule_id: str, title: str, summary: str, path: str, line: int | None, digest: str | None, domain: str) -> dict:
    fingerprint = stable_fingerprint(asset_id, source_ref, rule_id, path, line, title)
    return {
        "id": "cand-" + fingerprint[:16],
        "fingerprint": fingerprint,
        "title": title,
        "summary": summary,
        "status": "candidate",
        "confidence": "low",
        "asset_id": asset_id,
        "source_ref": source_ref,
        "domain": domain,
        "conditions": ["Review source context and deployment reachability before treating as a security issue."],
        "evidence": [{
            "kind": "local_static_heuristic",
            "description": "Rule pattern matched; raw source line intentionally omitted to prevent secret disclosure.",
            "source_ref": source_ref,
            "path": path,
            "start_line": line,
            "end_line": line,
            "artifact_digest": digest,
            "redacted": True,
        }],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tool_provenance": {"tool_id": "sentinel-local-heuristics", "rule_id": rule_id},
    }
