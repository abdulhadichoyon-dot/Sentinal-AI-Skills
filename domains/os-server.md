# Os Server Security Playbook

## Security objective
Host accounts, services, package state, boot, patching and administrative access.

## In-scope evidence
Server baseline configs, systemd/service units, SSH policy, package manifests, scheduled tasks and owner-approved compliance snapshots.

## Core control objectives
Minimal services; supported patch levels; least privilege; secure admin access; protected logs; hardened defaults; reliable recovery.

## Defensive review checklist
Review config and inventory snapshots; inspect weak permissions, debug services, unneeded listeners declared in config, patch lag and admin account lifecycle.

## Validation approach
No login attempts, password guessing, persistence tests, live host changes or remote scanning.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
