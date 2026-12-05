"""Dependency-free validation for Sentinel package records and integrity manifest."""
from __future__ import annotations
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

REQUIRED_DOMAINS = [
    'web-application','api','mobile','desktop-software','database-storage','cloud','network',
    'containers-orchestration','os-server','ai-llm','iot','ot-industrial','cryptography-key-management',
    'identity-access-management','software-supply-chain','security-operations','data-privacy',
    'governance-risk-compliance','business-continuity-resilience','physical-environmental'
]
REQUIRED_AGENTS = ['scanner.md','auditor.md','infrastructure.md','remediator.md','validator.md','guardian.md']
REQUIRED_POLICIES = [
    'authorization-and-scope.md','sandbox.md','approvals.md','data-protection.md',
    'prompt-injection.md','evidence-and-findings.md','secure-agent-runtime.md',
    'secure-remediation.md','identity-and-secrets.md'
]
IGNORED_MANIFEST_DIRS = {
    '.git', '.pytest_cache', '__pycache__', '.venv', 'venv', 'node_modules',
    '.next', '.mypy_cache', '.ruff_cache', '.tox', 'dist', 'build', 'pip-wheel-metadata'
}
VALID_STATUSES = {
    'candidate','confirmed','needs_validation','rejected','duplicate','accepted_risk',
    'fixed_pending_verification','verified_fixed','regressed'
}
VALID_VERDICTS = {'confirmed', 'needs_validation', 'rejected'}


def validate_findings(records: list[dict]) -> list[str]:
    errors: list[str] = []
    seen: set[str] = set()
    if not isinstance(records, list):
        return ['findings: must be a list']
    for i, item in enumerate(records):
        prefix = f'findings[{i}]'
        if not isinstance(item, dict):
            errors.append(f'{prefix}: must be object')
            continue
        for key in ('id','fingerprint','title','status','confidence','asset_id','source_ref','evidence','created_at'):
            if key not in item:
                errors.append(f'{prefix}: missing {key}')
        for key in ('id', 'title', 'asset_id', 'source_ref'):
            if key in item and (not isinstance(item[key], str) or not item[key].strip()):
                errors.append(f'{prefix}: {key} must be a non-empty string')
        created_at = item.get('created_at')
        if not isinstance(created_at, str):
            errors.append(f'{prefix}: created_at must be an ISO-8601 timestamp')
        else:
            try:
                parsed = datetime.fromisoformat(created_at.replace('Z', '+00:00'))
                if parsed.tzinfo is None:
                    errors.append(f'{prefix}: created_at must include timezone information')
            except ValueError:
                errors.append(f'{prefix}: created_at must be a valid ISO-8601 timestamp')
        if item.get('status') not in VALID_STATUSES:
            errors.append(f'{prefix}: invalid status')
        if 'verdict' in item:
            if item.get('verdict') not in VALID_VERDICTS:
                errors.append(f'{prefix}: invalid verdict')
            elif item.get('status') in VALID_VERDICTS and item.get('status') != item.get('verdict'):
                errors.append(f'{prefix}: verdict must match audit status')
        if item.get('confidence') not in {'low','medium','high'}:
            errors.append(f'{prefix}: invalid confidence')
        fp = item.get('fingerprint')
        if not isinstance(fp, str) or not re.fullmatch(r'[0-9a-f]{64}', fp):
            errors.append(f'{prefix}: fingerprint must be a lowercase SHA-256 hex digest')
        elif fp in seen:
            errors.append(f'{prefix}: duplicate fingerprint')
        else:
            seen.add(fp)
        if item.get('status') != 'confirmed' and item.get('severity') is not None:
            errors.append(f'{prefix}: severity is allowed only for confirmed findings')
        if item.get('status') != 'confirmed' and item.get('cvss') is not None:
            errors.append(f'{prefix}: CVSS is allowed only for confirmed findings')
        if item.get('status') == 'confirmed':
            validator = item.get('validator')
            if not isinstance(validator, dict) or validator.get('independent') is not True:
                errors.append(f'{prefix}: confirmed finding requires an independent validator record')
            if not item.get('evidence'):
                errors.append(f'{prefix}: confirmed finding requires evidence')
            if item.get('severity') not in {'critical', 'high', 'medium', 'low', 'informational'}:
                errors.append(f'{prefix}: confirmed finding requires a valid severity')
        if item.get('severity') is not None and item.get('severity') not in {'critical', 'high', 'medium', 'low', 'informational'}:
            errors.append(f'{prefix}: invalid severity')
        cvss = item.get('cvss')
        if cvss is not None and (isinstance(cvss, bool) or not isinstance(cvss, (int, float)) or not 0 <= cvss <= 10):
            errors.append(f'{prefix}: CVSS must be a number between 0 and 10')
        if item.get('status') == 'verified_fixed':
            if not item.get('remediation_ref'):
                errors.append(f'{prefix}: verified_fixed requires remediation_ref')
            validator = item.get('validator')
            if not isinstance(validator, dict) or validator.get('independent') is not True:
                errors.append(f'{prefix}: verified_fixed requires independent verification')
        ev = item.get('evidence')
        if not isinstance(ev, list):
            errors.append(f'{prefix}: evidence must be a list')
        else:
            for j, evidence in enumerate(ev):
                if not isinstance(evidence, dict) or evidence.get('redacted') is not True:
                    errors.append(f'{prefix}.evidence[{j}]: evidence must be object and explicitly redacted')
                    continue
                if not isinstance(evidence.get('description'), str) or not evidence['description'].strip():
                    errors.append(f'{prefix}.evidence[{j}]: description is required')
                if not isinstance(evidence.get('kind'), str) or not evidence['kind'].strip():
                    errors.append(f'{prefix}.evidence[{j}]: kind is required')
                if not isinstance(evidence.get('source_ref'), str) or not evidence['source_ref'].strip():
                    errors.append(f'{prefix}.evidence[{j}]: source_ref is required')
    return errors


def validate_manifest(root: str | Path) -> list[str]:
    root = Path(root)
    path = root / 'PACKAGE-MANIFEST.json'
    if not path.is_file():
        return ['missing PACKAGE-MANIFEST.json']
    errors: list[str] = []
    try:
        manifest = json.loads(path.read_text(encoding='utf-8'))
    except Exception as exc:
        return [f'invalid PACKAGE-MANIFEST.json: {exc}']
    skill_path = root / 'SKILL.md'
    skill_text = skill_path.read_text(encoding='utf-8') if skill_path.is_file() else ''
    version_match = re.search(r'(?m)^version: ([0-9]+\.[0-9]+\.[0-9]+)$', skill_text)
    expected_version = version_match.group(1) if version_match else None
    if not expected_version or manifest.get('version') != expected_version:
        errors.append('manifest version must match SKILL.md frontmatter')
    listed = manifest.get('files')
    if not isinstance(listed, list):
        return errors + ['manifest files must be a list']
    if manifest.get('file_count') != len(listed):
        errors.append('manifest file_count does not match the files list')
    seen: set[str] = set()
    for record in listed:
        if not isinstance(record, dict) or not isinstance(record.get('path'), str):
            errors.append('manifest entry must contain path')
            continue
        rel = record['path']
        if rel == 'PACKAGE-MANIFEST.json' or '\\' in rel:
            errors.append(f'invalid manifest path: {rel}')
            continue
        if rel in seen:
            errors.append(f'duplicate manifest path: {rel}')
            continue
        seen.add(rel)
        lexical_candidate = root / rel
        if lexical_candidate.is_symlink():
            errors.append(f'manifest entry must not be a symlink: {rel}')
            continue
        candidate = lexical_candidate.resolve()
        try:
            candidate.relative_to(root.resolve())
        except ValueError:
            errors.append(f'manifest path escapes package: {rel}')
            continue
        if not candidate.is_file():
            errors.append(f'manifest file missing: {rel}')
            continue
        data = candidate.read_bytes()
        if record.get('size_bytes') != len(data):
            errors.append(f'manifest size mismatch: {rel}')
        if record.get('sha256') != hashlib.sha256(data).hexdigest():
            errors.append(f'manifest hash mismatch: {rel}')
    actual = set()
    for candidate in root.rglob('*'):
        relative = candidate.relative_to(root)
        if any(part in IGNORED_MANIFEST_DIRS or part.endswith('.egg-info') or part.endswith('.dist-info') for part in relative.parts):
            continue
        if candidate.is_file() and relative.as_posix() != 'PACKAGE-MANIFEST.json' and candidate.suffix != '.pyc':
            actual.add(relative.as_posix())
    missing = actual - seen
    extra = seen - actual
    if missing:
        errors.append('manifest omits files: ' + ', '.join(sorted(missing)))
    if extra:
        errors.append('manifest lists unexpected files: ' + ', '.join(sorted(extra)))
    return errors


def validate_knowledge_registry(root: str | Path) -> list[str]:
    """Validate source catalog identity and prevent unresolved crosswalk references."""
    root = Path(root)
    path = root / 'knowledge/source-registry.json'
    errors: list[str] = []
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except Exception as exc:
        return [f'invalid knowledge source registry: {exc}']
    sources = data.get('sources')
    if not isinstance(sources, list) or not sources:
        return ['knowledge source registry must contain a non-empty sources list']
    ids = [item.get('source_id') for item in sources if isinstance(item, dict)]
    if len(ids) != len(sources) or any(not isinstance(item, str) or not item.strip() for item in ids):
        errors.append('knowledge source registry contains an invalid source record/source_id')
    if len(ids) != len(set(ids)):
        errors.append('knowledge source registry contains duplicate source_id values')
    known = set(ids)
    referenced: set[str] = set()
    for mapping in data.get('maps', []):
        if not isinstance(mapping, dict) or not isinstance(mapping.get('source_ids'), list):
            errors.append('knowledge source map must contain source_ids list')
            continue
        referenced.update(item for item in mapping['source_ids'] if isinstance(item, str))
    for mapping in data.get('mappings', []):
        if not isinstance(mapping, dict) or not isinstance(mapping.get('source'), str):
            errors.append('knowledge source mapping must contain source')
            continue
        referenced.add(mapping['source'])
    unresolved = sorted(referenced - known)
    if unresolved:
        errors.append('unresolved knowledge source IDs: ' + ', '.join(unresolved))

    # Validate the separate framework crosswalk against the same canonical IDs.
    # Otherwise a typo in this second map could silently outlive the catalog checks.
    framework_path = root / 'knowledge/framework-map.json'
    try:
        framework = json.loads(framework_path.read_text(encoding='utf-8'))
        framework_maps = framework.get('maps')
        if not isinstance(framework_maps, list) or not framework_maps:
            errors.append('framework map must contain a non-empty maps list')
        else:
            framework_refs: set[str] = set()
            for mapping in framework_maps:
                if not isinstance(mapping, dict) or not isinstance(mapping.get('source_ids'), list):
                    errors.append('framework map entries must contain source_ids lists')
                    continue
                if not isinstance(mapping.get('domain'), str) or not mapping['domain'].strip():
                    errors.append('framework map entries must contain a non-empty domain')
                framework_refs.update(item for item in mapping['source_ids'] if isinstance(item, str))
            missing_framework_refs = sorted(framework_refs - known)
            if missing_framework_refs:
                errors.append('unresolved framework-map source IDs: ' + ', '.join(missing_framework_refs))
    except Exception as exc:
        errors.append(f'invalid knowledge/framework-map.json: {exc}')

    for item in sources:
        if not isinstance(item, dict):
            continue
        if item.get('version_state') in {'draft','preview','bleeding-edge','withdrawn','superseded'}:
            for mapping in data.get('mappings', []):
                if isinstance(mapping, dict) and mapping.get('source') == item.get('source_id'):
                    assurance = str(mapping.get('assurance', '')).lower()
                    if not any(word in assurance for word in ('draft','withdrawn','historical','monitor')):
                        errors.append(f"non-final source {item.get('source_id')} is mapped without a non-normative assurance label")
    return errors


def validate_package(root: str | Path) -> list[str]:
    root = Path(root)
    errors: list[str] = []
    if not (root / 'SKILL.md').is_file():
        errors.append('missing SKILL.md')
    else:
        skill = (root / 'SKILL.md').read_text(encoding='utf-8')
        if not skill.startswith('---\n') or '\nname: sentinel-ai-universal\n' not in skill:
            errors.append('SKILL.md frontmatter invalid')
        version_match = re.search(r'(?m)^version: ([0-9]+\.[0-9]+\.[0-9]+)$', skill)
        if not version_match:
            errors.append('SKILL.md must declare a semantic version')
    for domain in REQUIRED_DOMAINS:
        if not (root / 'domains' / f'{domain}.md').is_file():
            errors.append(f'missing domain playbook: {domain}')
    for agent in REQUIRED_AGENTS:
        if not (root / 'agents' / agent).is_file():
            errors.append(f'missing agent: {agent}')
    for policy in REQUIRED_POLICIES:
        if not (root / 'policies' / policy).is_file():
            errors.append(f'missing policy: {policy}')
    for rel in ['docs/ASSURANCE-MODEL.md','docs/SECURITY-ARCHITECTURE.md','docs/RELEASE-GATES.md','docs/LOCAL-AUDIT-RUNBOOK.md','docs/TEST-STRATEGY.md','docs/INSTALLATION.md','CHANGELOG.md','CONTRIBUTING.md','SECURITY.md']:
        if not (root / rel).is_file():
            errors.append(f'missing core documentation: {rel}')
    schema_dir = root / 'schemas'
    if schema_dir.exists():
        for schema in schema_dir.glob('*.json'):
            try:
                json.loads(schema.read_text(encoding='utf-8'))
            except Exception as exc:
                errors.append(f'invalid JSON {schema.name}: {exc}')
    else:
        errors.append('missing schemas directory')
    for rel in ['knowledge/source-registry.json','knowledge/framework-map.json']:
        try:
            json.loads((root / rel).read_text(encoding='utf-8'))
        except Exception as exc:
            errors.append(f'invalid {rel}: {exc}')
    errors.extend(validate_knowledge_registry(root))
    errors.extend(validate_manifest(root))
    return errors
