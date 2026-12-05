# Release Gates

A release cannot claim production readiness until every applicable gate has evidence, an owner, and an independent reviewer.

## Gate 1: Product and scope
- The asset owner and authorized methods are explicit.
- All 20 security domains have an applicability decision and coverage state.
- Safety restrictions and excluded operations are enforced, not merely documented.

## Gate 2: Application security
- Authentication and MFA policy are documented for privileged accounts.
- Server-side authorization is checked for every API route and object.
- Tenant isolation is tested across database, caches, queues, search, object storage, exports and logs.
- Input validation, output encoding, CSRF, CORS, session security, rate limits and abuse controls are reviewed.
- Secrets are stored server-side, rotated, scoped and absent from client bundles and model context.

## Gate 3: Agent and tool security
- Prompt injection tests cover repository files, issues, scanner outputs, web content and model outputs.
- Tool allowlists are enforced by a policy gateway.
- No agent has ambient shell/network/credentials.
- Worker isolation and resource limits are tested from an adversarial test harness by authorized reviewers.
- Tool/rule/data versions are pinned and provenance is recorded.

## Gate 4: Data protection
- Data inventory, classification, retention, deletion and export procedures exist.
- Sensitive fields are redacted before model calls, logs and artifacts.
- Backups are encrypted and restore-tested.
- Cross-tenant access tests pass.

## Gate 5: Reliability and response
- Alert routing and incident ownership are documented.
- Kill switch and job cancellation are tested.
- Rollback and disaster recovery procedures are exercised.
- Failure modes produce safe stop states and never fail open.

## Gate 6: Independent assurance
- Code, infrastructure, threat model and deployment configuration receive independent review.
- Relevant security tests pass for the release commit.
- Findings and accepted risks have owners and expiry dates.
- Package manifest hashes, release notes, licenses and provenance are verified.

A failed or untested gate is a release blocker or an explicitly accepted risk signed by an authorized owner. It must not be hidden in a green dashboard.
