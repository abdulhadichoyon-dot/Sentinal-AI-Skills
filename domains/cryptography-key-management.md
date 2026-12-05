# Cryptography Key Management Security Playbook

## Security objective
Key, algorithm, protocol, certificate, secret, HSM/KMS and dependent-service lifecycle.

## In-scope evidence
Crypto configuration, TLS policy, certificate inventories, key references, HSM/KMS policy, library versions and protocol documentation.

## Core control objectives
Approved modern primitives; correct mode/protocol use; key separation; rotation/revocation; crypto agility; PQC migration planning.

## Defensive review checklist
Inventory algorithms and key purposes; flag deprecated/weak choices for review; trace certificate ownership/expiry; inspect random generation and key storage boundaries.

## Validation approach
Never generate replacement production keys or change algorithms automatically; do not hand-roll cryptography. Use NIST FIPS 203/204/205 and current transition guidance.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
