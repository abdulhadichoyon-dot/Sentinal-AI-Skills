"""Read-only environment capability inventory. Does not execute scanner binaries."""
from __future__ import annotations
import shutil
from typing import Any

TOOLS = {
    "semgrep": "Semgrep static analysis", "gitleaks": "Secret scanning",
    "osv-scanner": "Dependency vulnerability analysis", "trivy": "Filesystem and dependency analysis",
    "checkov": "Infrastructure-as-code checks", "codeql": "CodeQL CLI analysis",
    "zaproxy": "OWASP ZAP (not invoked by this local-only build)",
}

def inspect_environment() -> dict[str, Any]:
    found, missing = [], []
    for executable, purpose in TOOLS.items():
        path = shutil.which(executable)
        item = {"tool": executable, "purpose": purpose, "available": bool(path)}
        if path:
            item["path"] = path
            found.append(item)
        else:
            missing.append(item)
    return {"mode": "read-only-capability-inventory", "execution_performed": False,
            "network_access_performed": False, "available_tools": found, "unavailable_tools": missing,
            "note": "Presence does not prove tool integrity, version suitability, safe configuration, or scan coverage. Sentinel does not execute these tools in this release."}
