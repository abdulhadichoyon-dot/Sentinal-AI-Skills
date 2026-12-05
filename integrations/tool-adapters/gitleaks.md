# Gitleaks adapter contract

## Status
Specification only. No binary is bundled or invoked by this release.

## Accepted input/output
Gitleaks JSON.

## Normalization and safety
Never include detected secret values in the normalized result. Preserve rule id, redacted file/path/line, fingerprint, and verification status. Never test the credential. Recommend owner-controlled rotation.

## Required provenance
Tool version, adapter version, ruleset/database version and timestamp, target source ref, command profile (if executed by a future approved worker), exit status, parser version and report digest.

## Failure behavior
Malformed, oversized, stale or unsupported reports are rejected or marked incomplete. Never silently discard parser errors or interpret missing output as a clean scan.
