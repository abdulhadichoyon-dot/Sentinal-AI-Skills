# Desktop Software Security Playbook

## Security objective
Local user, OS, update, IPC, plugin, and data boundaries.

## In-scope evidence
Installers, auto-updaters, IPC endpoints, local databases, file associations, plugin systems, signing and crash reporting.

## Core control objectives
Signed updates; least privilege; safe IPC authorization; secure file permissions; predictable update rollback; no secrets in logs or crash dumps.

## Defensive review checklist
Review updater trust roots and signature checks; inspect privileged helper boundaries, path handling, plugin trust, auto-start behavior, local storage and uninstall cleanup.

## Validation approach
Use disposable VMs and test accounts for authorized tests. No persistence, stealth or privilege escalation experiments.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
