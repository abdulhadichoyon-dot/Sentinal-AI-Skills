# Semgrep adapter contract

## Status
Specification only. No binary is bundled or invoked by this release.

## Accepted input/output
Semgrep JSON/SARIF.

## Normalization and safety
Normalize rule id, severity as a tool hint, path, line range, message, metadata, and tool/ruleset version. Scanner severity is not final Sentinel severity. Pin ruleset and record license. No external rule fetch during a run.

## Required provenance
Tool version, adapter version, ruleset/database version and timestamp, target source ref, command profile (if executed by a future approved worker), exit status, parser version and report digest.

## Failure behavior
Malformed, oversized, stale or unsupported reports are rejected or marked incomplete. Never silently discard parser errors or interpret missing output as a clean scan.
