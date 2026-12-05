# Checkov adapter contract

## Status
Specification only. No binary is bundled or invoked by this release.

## Accepted input/output
Checkov JSON.

## Normalization and safety
Normalize check id, resource address, file/line, guideline link and policy bundle version. Review false positives and resource context; do not mutate cloud resources.

## Required provenance
Tool version, adapter version, ruleset/database version and timestamp, target source ref, command profile (if executed by a future approved worker), exit status, parser version and report digest.

## Failure behavior
Malformed, oversized, stale or unsupported reports are rejected or marked incomplete. Never silently discard parser errors or interpret missing output as a clean scan.
