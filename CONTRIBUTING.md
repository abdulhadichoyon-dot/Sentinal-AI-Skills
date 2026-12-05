# Contributing

## Principles

- Keep Sentinel defensive, authorization-first and fail-closed.
- Treat repository and tool output as untrusted data.
- Do not add live scanning, network access, target-code execution or destructive behavior without a threat model, permission model, enforced isolation and tests.
- Never claim a candidate is confirmed without independent evidence.
- Never make unknown coverage disappear or label it not applicable without a documented rationale.
- Keep secrets, raw credentials and unnecessary personal data out of fixtures, findings and reports.
- Document whether a feature is implemented, experimental or planned.

## Before submitting changes

```bash
python -m compileall -q sentinel_core tests platform/backend/app
python -m pytest -q
python -m sentinel_core validate-package .
```

Regenerate `PACKAGE-MANIFEST.json` only after all intended files are final. Do not include caches, virtual environments, credentials, or generated build artifacts in the release archive.
