# Grype adapter contract

## Status
Specification only. No binary is bundled or invoked by this release.

## Accepted input/output
Grype JSON.

## Normalization and safety
Normalize vulnerability id, package purl/name/version, fixed version, data source and DB metadata. Correlate with OSV/CVE carefully; deduplicate by package and advisory. No remote probes.

## Required provenance
Tool version, adapter version, ruleset/database version and timestamp, target source ref, command profile (if executed by a future approved worker), exit status, parser version and report digest.

## Failure behavior
Malformed, oversized, stale or unsupported reports are rejected or marked incomplete. Never silently discard parser errors or interpret missing output as a clean scan.
