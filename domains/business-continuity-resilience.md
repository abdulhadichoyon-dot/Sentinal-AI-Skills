# Business Continuity Resilience Security Playbook

## Security objective
Critical service, dependency, recovery, backup, failover and crisis decision boundaries.

## In-scope evidence
Business impact analysis, RTO/RPO, restore logs, backup policy, dependency maps and exercise reports.

## Core control objectives
Tested restore; protected backups; documented recovery roles; realistic RTO/RPO; dependency and supplier resilience.

## Defensive review checklist
Compare stated RTO/RPO with restore evidence; inspect backup immutability, access, retention, geographic dependency and exercise findings.

## Validation approach
Do not trigger failover, delete backups, conduct outage tests or disrupt live services.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
