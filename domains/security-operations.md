# Security Operations Security Playbook

## Security objective
Detection, response, escalation, evidence, observability and recovery workflows.

## In-scope evidence
Logging configs, alert rules, runbooks, SIEM schemas, incident tickets and owner-provided sanitized telemetry.

## Core control objectives
Useful tamper-resistant audit trail; alert ownership; triage SLAs; safe evidence preservation; rehearsed incident and recovery plans.

## Defensive review checklist
Check coverage of identity/data/admin events, alert routing, suppression rules, clock sync, retention and incident handoffs. Review synthetic examples before production telemetry.

## Validation approach
No unapproved live response actions, account disablement, containment, destructive cleanup or evidence alteration.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
