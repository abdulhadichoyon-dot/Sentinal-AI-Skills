# Software Supply Chain Security Playbook

## Security objective
Source, contributor, dependency, build, artifact, registry, signing and release trust.

## In-scope evidence
Lockfiles, SBOMs, provenance, CI workflows, dependency update config, release signatures, package metadata and build containers.

## Core control objectives
Pinned dependencies; minimal trusted actions; provenance and signed artifacts; secretless/short-lived CI identity; reviewable releases; vulnerability response.

## Defensive review checklist
Inspect dependency sources and lockfile drift; review CI permission scopes, third-party action pinning, artifact signing, build isolation, release approvals and SBOM completeness.

## Validation approach
Do not publish packages, trigger releases, change repo protections or test credentials. Treat all imported advisory records as untrusted until source-checked.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
