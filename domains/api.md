# Api Security Playbook

## Security objective
Machine-to-machine and client-to-service authorization, schema, and resource boundaries.

## In-scope evidence
Route definitions, OpenAPI specs, serializers, auth middleware, pagination, webhook handlers, rate limits, idempotency and versioning.

## Core control objectives
Object- and function-level authorization; strict schema validation; bounded payloads and pagination; safe error contracts; replay-resistant webhook verification; quotas and abuse throttles.

## Defensive review checklist
Build an endpoint-to-principal/resource matrix; verify every operation and alternate HTTP method; check property-level filtering; inspect mass assignment, batch operations, export routes, webhook trust, and tenant scoping.

## Validation approach
Use contract tests and local fixtures with multiple synthetic users/tenants. Avoid live fuzzing, high-volume tests, and production state changes.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
