# Iot Security Playbook

## Security objective
Device identity, firmware, provisioning, update, gateway, telemetry and cloud backend.

## In-scope evidence
Firmware manifests, update metadata, device certificates, mobile companion apps, MQTT/HTTP config and SBOMs.

## Core control objectives
Unique device identity; secure provisioning; authenticated update; protected keys; minimal exposed services; lifecycle and decommissioning.

## Defensive review checklist
Review firmware provenance, debug configuration, update signature design, credential reuse, device inventory, telemetry privacy and end-of-life process.

## Validation approach
No RF interference, device takeover attempts or live device probing. Review authorized source and lab fixtures.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
