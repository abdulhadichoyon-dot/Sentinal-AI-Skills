# Network Security Playbook

## Security objective
Approved network zones, service identities, trust gateways and data flows.

## In-scope evidence
Network diagrams, firewall/IaC rules, DNS/TLS config, proxy config, service mesh policy and owner-provided flow logs.

## Core control objectives
Default-deny segmentation; explicit ingress/egress; authenticated service identity; secure DNS/TLS; monitored administrative paths.

## Defensive review checklist
Compare intended and declared flows; review overly broad rules, trust in forwarded headers, exposed management surfaces, certificate expiry process and DNS ownership.

## Validation approach
No port scanning, packet capture outside scope, traffic generation or active network testing in the local skill.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
