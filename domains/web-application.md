# Web Application Security Playbook

## Security objective
Browser, server, session, and user-data trust boundaries.

## In-scope evidence
Routes/controllers, middleware, templates, upload flows, cache/CDN settings, OAuth callbacks, session and CSRF configuration.

## Core control objectives
Server-side authorization on every object and action; contextual output encoding; request-bound CSRF defenses; secure cookie flags; strict upload validation and storage isolation; restrictive security headers; safe error handling.

## Defensive review checklist
Trace identity and role to each sensitive handler; compare object-level checks across read/write/export paths; inspect trusted proxy assumptions; review redirect and URL-fetch allowlists; verify security headers and cookie attributes from source/configuration.

## Validation approach
Use unit tests and local dummy users/data to verify deny cases, object ownership, session invalidation, upload constraints, and error behavior. Never probe a public deployment without a separate written scope.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
