# Sentinel Assurance Model

Sentinel separates activity, evidence, and assurance. Running a tool is not the same as covering a control; a matching pattern is not a confirmed vulnerability; a passing test is not proof that every behavior is safe.

## Evidence classes

| Class | Meaning | Allowed conclusion |
|---|---|---|
| E0: assertion | Owner or agent statement without corroborating artifact | Context only |
| E1: source/config evidence | Exact source ref, path, line range, config snapshot, or digest | Candidate or design observation |
| E2: deterministic local check | Reproducible unit test, static rule, or fixture result in an approved environment | Supports a finding; limitations remain |
| E3: independent corroboration | Separate reviewer/tool/test confirms the same security property | Can support confirmed status |
| E4: operational evidence | Owner-approved production telemetry or configuration evidence with provenance | Operational assurance for the stated window only |

An evidence item must have source identity, collection time, method, scope, integrity reference, redaction state, and custodian where applicable. Never store secrets as evidence. Avoid collecting personal data when a digest, synthetic fixture, or redacted excerpt is sufficient.

## Finding lifecycle

`candidate → needs_validation → confirmed → remediation_proposed → approved → fixed_pending_verification → verified_fixed`

Alternative terminal states are `rejected`, `duplicate`, and `accepted_risk`. A confirmed finding needs a validator independent from the person or agent that originated the candidate. A verified fix needs a second independent review of the exact resulting source ref and test evidence. Regression returns the item to `regressed` and creates a new review task.

## Assurance grades

These are internal communication labels, not certifications:

- **A0 / Unknown:** no relevant evidence has been reviewed.
- **A1 / Inspected:** source/configuration has been reviewed; test coverage is limited.
- **A2 / Checked:** documented checks passed for named components and a fixed source ref.
- **A3 / Independently verified:** a distinct validator corroborated relevant properties with repeatable evidence.
- **A4 / Operationally monitored:** named controls have owner-approved monitoring, alert handling, and recent operational evidence.

Never derive an asset-wide grade by averaging unrelated domains. Report each domain and component separately. A low grade can mean missing evidence rather than proven insecurity. A high grade never means “unhackable.”

## Coverage semantics

- `covered`: the exact unit was checked and evidence is attached.
- `partial`: only part of the unit was checked; describe what remains.
- `blocked`: a safety, access, or tool constraint prevented the check.
- `deferred`: not run in this profile or time window.
- `out_of_scope`: explicitly excluded by the authorization record.
- `not_applicable`: supported by an owner-reviewed architecture fact, not convenience.

A clean scanner output can only cover the checks represented by that scanner, ruleset, version, and source ref. It cannot close unrelated coverage units.

## Severity and risk

Use severity only for confirmed findings. Explain impact, affected principals/data, exposure, prerequisites, compensating controls, confidence, and business context. CVSS requires a defensible vector and exact version. Do not infer a CVSS score from a title or scanner label. KEV presence is a prioritization signal, not a severity substitute. Keep business risk separate from technical severity.

## Evidence integrity

Record SHA-256 digests for artifacts where practical, but do not mistake a digest for a signature or proof of authorship. Prefer signed upstream releases, verified tags, pinned rule packs, immutable source refs, and attested build provenance. Clock skew, mutable URLs, generated reports, and untrusted scanner output must be called out.
