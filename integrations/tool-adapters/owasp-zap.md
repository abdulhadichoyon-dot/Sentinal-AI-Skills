# OWASP ZAP adapter contract

## Status
Specification only. No binary is bundled or invoked by this release.

## Accepted input/output
ZAP JSON/XML report.

## Normalization and safety
This release supports report import only. Passive findings from an owner-provided report may be triaged. Do not spider, active-scan, fuzz or probe live targets through this adapter. For future local fixture mode require a disposable local-only app and network isolation.

## Required provenance
Tool version, adapter version, ruleset/database version and timestamp, target source ref, command profile (if executed by a future approved worker), exit status, parser version and report digest.

## Failure behavior
Malformed, oversized, stale or unsupported reports are rejected or marked incomplete. Never silently discard parser errors or interpret missing output as a clean scan.
