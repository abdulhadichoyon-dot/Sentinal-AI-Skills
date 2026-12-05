# Trivy adapter contract

## Status
Specification only. No binary is bundled or invoked by this release.

## Accepted input/output
Trivy JSON.

## Normalization and safety
Normalize target, artifact type, vulnerability or misconfiguration id, package/config path and reference metadata. Record DB timestamp and scanner version; do not assume a high severity label is Sentinel-confirmed.

## Required provenance
Tool version, adapter version, ruleset/database version and timestamp, target source ref, command profile (if executed by a future approved worker), exit status, parser version and report digest.

## Failure behavior
Malformed, oversized, stale or unsupported reports are rejected or marked incomplete. Never silently discard parser errors or interpret missing output as a clean scan.
