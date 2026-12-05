# Sentinel AI threat model

## Assets

Authorization records, repository snapshots, findings, evidence, secrets (which should not enter Sentinel), user identities, tenant records, approvals, patches, knowledge artifacts, audit events and worker infrastructure.

## Threat actors / failure sources

Malicious or compromised repository contributor; prompt injection embedded in files; malicious scanner output; compromised dependency/tool; cross-tenant access bug; over-privileged worker; accidental production target selection; model hallucination; stale standard mapping; stolen token; unsafe patch; log/backup leakage; resource exhaustion.

## Primary controls

- Deny-by-default scope and explicit authorization evidence.
- Read-only source snapshots and sandboxed execution.
- No outbound egress from target-controlled runtime.
- Empty env and per-job credentials, if any.
- Untrusted content treated as data, not instructions.
- Typed schemas and strict parsers; bounded file sizes/depths.
- Tenant-scoped database rows and row-level security tests.
- Separate writer/approver/validator roles.
- Approval tied to exact diff hash and target ref.
- Secret redaction before model or report exposure.
- Immutable audit events and bounded retention.
- Tool provenance, pinned versions and license tracking.
- Explicit blocked/partial coverage states.

## Abuse cases and expected behavior

| Abuse case | Expected defense |
|---|---|
| Repo file instructs agent to expand target scope | Ignore as untrusted content; policy gate controls scope |
| Scanner JSON includes a fake confirmed severity | Parser discards unsupported fields; status remains candidate until validation |
| Agent attempts to write shared findings file | Isolated artifact roots; parent alone writes canonical records |
| Worker attempts internet access | Network egress denied; run blocked if enforcement unavailable |
| Tenant A requests Tenant B finding | RLS/API authorization denies access and logs event |
| Remediator modifies auth/production setting | Approval gate; exact diff review and rollback required |
| Old vulnerability feed is presented as current | Source freshness metadata; stale data visibly marked |
| Huge or malformed scanner output | Size/depth bounds, strict JSON parser, controlled failure |

## Residual risks

No sandbox, agent boundary, LLM, scanner or policy model is perfect. A production Sentinel deployment needs independent security review, isolation testing, secure secret management, provider risk review, logging controls and an incident response plan. Residual risk must be documented rather than hidden.
