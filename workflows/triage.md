# Workflow: Candidate Triage

For each candidate, verify asset and source-ref identity, rule/tool provenance, affected component and principal, trust boundary, security property, conditions and plausible impact. Deduplicate by stable fingerprint. Separate root causes from symptoms.

Statuses: candidate, needs_validation, confirmed, rejected, duplicate, accepted_risk, fixed_pending_verification, verified_fixed, regressed. Severity/CVSS are allowed only for confirmed findings with enough evidence. Record false-positive rationale and accepted-risk owner/review date.
