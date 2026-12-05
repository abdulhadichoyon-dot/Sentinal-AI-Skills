# Database Storage Security Playbook

## Security objective
Tenant, service, row, object, backup, and key boundaries.

## In-scope evidence
Database roles, migrations, row-level policies, object storage buckets, backup jobs, search indexes, caches and data exports.

## Core control objectives
Least-privilege roles; server-side authorization; tenant isolation; encrypted transport/storage; tested backups; retention and deletion; safe migrations.

## Defensive review checklist
Map every application principal to database roles; inspect RLS policies and bypass roles; test two synthetic tenants; review public bucket/listing policy, backup access, migration reversibility and log redaction.

## Validation approach
Use synthetic data and disposable databases. Never dump production data or perform destructive tests.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
