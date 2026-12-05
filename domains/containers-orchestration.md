# Containers Orchestration Security Playbook

## Security objective
Image, registry, workload, node, namespace and orchestration control planes.

## In-scope evidence
Dockerfiles, Compose, Kubernetes manifests, Helm charts, admission policies, registry metadata and SBOMs.

## Core control objectives
Minimal trusted images; non-root workloads; read-only filesystem where possible; resource limits; secret isolation; restricted capabilities; signed provenance.

## Defensive review checklist
Review privileged flags, host mounts, host networking, service-account permissions, namespace boundaries, image pinning, probes, resource requests and admission rules.

## Validation approach
Use static manifest review and owner-provided scan results; do not execute unknown images or deploy changes.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
