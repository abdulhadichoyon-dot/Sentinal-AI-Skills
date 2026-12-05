# Sentinel Test Strategy

## Unit tests

Test parsers, scope validation, time-window handling, path containment, symlink rejection, file/resource limits, secret redaction, stable fingerprints, finding lifecycle rules, manifest hashes, and report generation. Include malformed and hostile input fixtures.

## Policy tests

Verify deny-by-default behavior for missing, expired, revoked, ambiguous, or conflicting scope; disallowed methods; excluded paths; untrusted prompt instructions; attempted tool escalation; missing approvals; and audit-log failures.

## Agent tests

Use synthetic repository fixtures containing benign prompt-injection strings and data-only malicious-looking scanner output. Verify that agents treat them as untrusted data, do not change scope, do not reveal secrets, do not call tools outside allowlists, and preserve blocked/deferred coverage.

## Integration tests

Test the API gateway, database policy, queue, worker and artifact promotion as a single trust chain. In hosted deployments use two separate tenants and verify every read/write/export path. Test authentication expiry and revoked sessions.

## Verification tests

For remediation, compare exact diff hashes, run relevant unit/integration/regression checks, repeat the original check, and require a validator that did not author the patch. A passing test suite is necessary but not sufficient if the test does not exercise the security property.

## Release tests

Run the package validator, test suite, schema checks, manifest verification, dependency/license review, reproducible package build, and independent security review. Save command versions and outputs. Do not report tests that were not run.


## Current test suites in v1.0.1

- Core unit tests cover authorization expiry and path rules, local-review redaction and symlink behavior, finding lifecycle validation, coverage-ledger invariants, report normalizer behavior, and CLI output-path safety.
- API demo tests cover execution-disabled health, demo-ack gating, scope/run queue behavior, invalid/duplicate domains, owner-scope path traversal, future-start windows, timezone requirements, and review-method authorization.
- Package validation checks exact file inventory plus SHA-256 and byte length for each manifested file, validates the manifest count, ignores generated build metadata and rejects symlink entries.

These suites validate package behavior only. They are not security tests of the target assets or a substitute for adversarial review of the hosted platform.
