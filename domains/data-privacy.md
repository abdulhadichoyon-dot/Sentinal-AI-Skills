# Data Privacy Security Playbook

## Security objective
Collection, purpose, consent, processing, access, transfer, retention and deletion boundaries.

## In-scope evidence
Data maps, API schemas, logs, analytics SDK config, export/delete workflows, model provider settings and retention policies.

## Core control objectives
Minimization; purpose limitation; access control; retention; deletion; transparency; encryption; redacted observability.

## Defensive review checklist
Trace sensitive fields from collection to logs, analytics, backups, exports, AI context and deletion. Review minimization and privacy-by-default settings.

## Validation approach
Use synthetic or anonymized data. Do not access personal records or infer sensitive traits.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
