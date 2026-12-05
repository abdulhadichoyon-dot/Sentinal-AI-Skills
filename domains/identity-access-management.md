# Identity Access Management Security Playbook

## Security objective
Human, service, agent, tenant, role, session, federation and recovery boundaries.

## In-scope evidence
Auth flows, role matrices, OAuth/OIDC settings, service accounts, MFA policy, session management and recovery procedures.

## Core control objectives
Least privilege; MFA for privileged access; server-side authorization; secure session lifecycle; controlled account recovery; short-lived service credentials.

## Defensive review checklist
Map each role to actions; inspect privilege inheritance, stale accounts, token scope/audience, redirect allowlists, session invalidation and break-glass auditability.

## Validation approach
Do not attempt account takeover, credential stuffing, recovery abuse or tests against real identities.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
