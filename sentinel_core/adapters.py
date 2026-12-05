"""Safe import-only adapter facade. No subprocess or network execution."""
from .normalize import normalize_semgrep, normalize_gitleaks, normalize_osv, normalize_trivy, normalize_checkov

ADAPTERS = {
    'semgrep': normalize_semgrep,
    'gitleaks': normalize_gitleaks,
    'osv-scanner': normalize_osv,
    'trivy': normalize_trivy,
    'checkov': normalize_checkov,
}

def import_report(tool_id: str, payload: object, asset_id: str, source_ref: str) -> list[dict]:
    """Normalize a trusted-by-owner, sanitized JSON report into unconfirmed candidates."""
    if tool_id not in ADAPTERS:
        raise ValueError(f'No import adapter for {tool_id!r}; this build does not execute tools.')
    return ADAPTERS[tool_id](payload, asset_id, source_ref)
