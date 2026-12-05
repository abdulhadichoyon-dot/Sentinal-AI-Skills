# Evidence and Findings Policy

A finding is a falsifiable security claim with a specific asset, source ref, affected component/principal, violated property, conditions, impact and evidence. A scanner alert is only a candidate until validated.

## Evidence requirements
- Stable asset ID and immutable source ref.
- Tool and ruleset version, database snapshot, collection timestamp and method.
- Canonical path and line/range or configuration key where relevant.
- Artifact digest where available and safe.
- Explicit redaction state and minimal retained content.
- Provenance and limitations.

Do not store raw passwords, tokens, private keys, full secret-bearing lines, unnecessary personal data or production records. For secrets, preserve rule ID, file path, line and digest only; never test the credential.

## Finding lifecycle
Candidates are unconfirmed. Confirmation needs independent corroboration and a validator record that is distinct from the hunter and patch author. Severity/CVSS may be assigned only after confirmation and with sufficient evidence. `verified_fixed` requires a remediation reference, exact post-fix source ref and independent validation.

## False positives
Record the reason and supporting evidence for rejection, duplicate or accepted risk. Do not silently delete candidates. Accepted risk needs a named owner, rationale, compensating controls, review date and expiry.

## Reporting
Separate confirmed findings, candidates, rejected alerts and coverage gaps. Distinguish failed checks from skipped checks. A clean report means only that the named checks did not find issues in the stated scope/ref/window; it is not a universal assurance claim.
