# Ai Llm Security Playbook

## Security objective
Model, prompt, retrieval, tool, tenant, training-data and output trust boundaries.

## In-scope evidence
System/developer policy, tool schemas, RAG ingestion, vector metadata filters, model routing, eval datasets, provider settings and logs.

## Core control objectives
Instruction/data separation; per-user retrieval authorization; least-privilege tools; output validation; sensitive-context minimization; robust evals; model provenance.

## Defensive review checklist
Test with synthetic adversarial documents; inspect retrieval access checks, tool argument validation, output sinks, data retention, model switching, training-use settings and evaluation coverage.

## Validation approach
No real data exfiltration, harmful prompt-bypass recipes, unauthorized tool execution or attempts to extract model/provider secrets.

## Finding quality bar
A candidate must name the affected component, source ref, location or control evidence, violated security property, realistic conditions, potential impact and confidence. Distinguish a missing document from a failed control. Use `needs_validation` where the evidence is incomplete. Never infer exploitability from a pattern match alone.

## Remediation principles
Prefer secure defaults, least privilege, explicit trust boundaries, well-supported platform features, simple changes, owner review, regression tests and independent verification. Avoid home-grown cryptography, broad permission changes, production changes without approval, and fixes that merely suppress alerts.

## Out-of-scope by default
No unauthorized access, stealth, persistence, credential use, destructive testing, high-volume requests, live target probing, or changes to production. Follow the authorization record and the domain-specific safety constraints above.
