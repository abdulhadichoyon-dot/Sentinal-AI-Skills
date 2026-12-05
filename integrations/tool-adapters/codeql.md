# CodeQL adapter contract

## Status
Specification only. No binary is bundled or invoked by this release.

## Accepted input/output
SARIF.

## Normalization and safety
Normalize rule id, message, artifact URI, region, tool version, query pack/version and partial fingerprints. Check product terms/eligibility before use; do not share proprietary query content unless licensed.

## Required provenance
Tool version, adapter version, ruleset/database version and timestamp, target source ref, command profile (if executed by a future approved worker), exit status, parser version and report digest.

## Failure behavior
Malformed, oversized, stale or unsupported reports are rejected or marked incomplete. Never silently discard parser errors or interpret missing output as a clean scan.
