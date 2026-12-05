# Mobile Security Playbook

## Security objective
Device, app, backend, OS, and user-data boundaries.

## In-scope evidence
Android/iOS manifests, exported components, deep links, local storage, network stack, permissions, backup settings, signing and build pipelines.

## Core control objectives
Minimize permissions; protect local secrets with platform facilities; validate deep-link trust; enforce TLS correctly; prevent sensitive backup/log exposure; verify app signing and update chain.

## Defensive review checklist
Review platform configuration and SDK versions; map MASVS controls to MASWE weaknesses and MASTG tests; inspect WebView bridges, exported components, debug flags, certificate policy and sensitive-data lifecycle.

## Validation approach
Test only owner-provided builds and local emulator/device fixtures. Do not bypass device security controls or target third-party apps.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
