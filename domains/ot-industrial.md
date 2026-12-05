# Ot Industrial Security Playbook

## Security objective
Safety, process continuity, engineering workstations, control zones and vendor access.

## In-scope evidence
Approved architecture diagrams, asset inventories, change records, vendor access policy, backup/recovery evidence and passive logs.

## Core control objectives
Safety-first segmentation; controlled vendor access; validated change windows; tested manual recovery; passive monitoring; documented dependencies.

## Defensive review checklist
Review documentation, access approvals, backup evidence and zone boundaries with system owners. Identify single points of failure and unsupported systems without touching control networks.

## Validation approach
Never scan, fuzz, modify, restart or simulate commands on live industrial systems. Any active testing requires specialist authorization and safety management outside this skill.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
