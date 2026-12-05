# Physical Environmental Security Playbook

## Security objective
Facilities, hardware custody, power, cooling, environmental monitoring and physical access.

## In-scope evidence
Owner-approved physical access policy, asset inventory, facility reports, visitor records and resilience plans.

## Core control objectives
Layered access; visitor control; asset tracking; tamper reporting; environmental/power resilience; safe disposal.

## Defensive review checklist
Review policy and sanitized logs; verify ownership and custody processes; inspect documented dependencies between facility controls and digital access.

## Validation approach
No entry, bypass, surveillance, lock testing or physical probing. Site visits and controls testing require facility-owner approval and supervision.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
