# OSV-Scanner adapter contract

## Status
Specification only. No binary is bundled or invoked by this release.

## Accepted input/output
OSV JSON.

## Normalization and safety
Normalize package ecosystem/name/version, advisory identifiers, affected ranges, fixed version if supplied, database timestamp and package path. Offline/pinned DB snapshot only; no arbitrary dependency downloads.

## Required provenance
Tool version, adapter version, ruleset/database version and timestamp, target source ref, command profile (if executed by a future approved worker), exit status, parser version and report digest.

## Failure behavior
Malformed, oversized, stale or unsupported reports are rejected or marked incomplete. Never silently discard parser errors or interpret missing output as a clean scan.
