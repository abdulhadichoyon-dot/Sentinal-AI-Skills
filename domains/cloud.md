# Cloud Security Playbook

## Security objective
Tenant, account, workload, identity, network, control-plane and metadata boundaries.

## In-scope evidence
IaC, IAM policies, security groups, object storage, KMS, secrets manager, service roles, metadata settings and deployment templates.

## Core control objectives
Least privilege; private-by-default storage; strong identity boundaries; controlled egress; audit logs; managed key lifecycle; immutable backup and recovery.

## Defensive review checklist
Review policy diffs and privilege scope; identify public exposure in configuration; inspect identity federation, secret access, logging, encryption and backup policies.

## Validation approach
Use configuration review and cloud-provider policy reports supplied by the owner. Do not enumerate or alter live cloud resources.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
