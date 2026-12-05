# Governance Risk Compliance Security Playbook

## Security objective
Ownership, policy, risk acceptance, supplier management and assurance evidence.

## In-scope evidence
Policies, control registers, risk logs, audit trails, supplier attestations and change records.

## Core control objectives
Named control owners; review cadence; traceable evidence; expiring risk acceptance; change control; no unsupported compliance claims.

## Defensive review checklist
Map controls to implemented evidence, note control owners and dates, distinguish design from operating effectiveness, and record exceptions and remediation.

## Validation approach
Do not claim certification or legal compliance from a checklist or mapping alone.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
