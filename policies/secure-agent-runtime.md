# Secure Agent Runtime Policy

## Purpose
Prevent an AI agent, model response, tool result, or untrusted repository artifact from acquiring authority that the owner did not grant.

## Trust rule
Model output is a proposal, never an authorization decision. A model cannot create or expand scope, approve itself, suppress audit records, grant credentials, change retention, or bypass a human approval gate.

## Required controls
1. Give each agent a role-bound task contract with asset, source ref, allowed read paths, permitted tools, output schema, time budget and stop conditions.
2. Enforce permissions outside the model in a policy gateway. Natural-language instructions alone are not an access-control mechanism.
3. Use typed tool schemas with strict input validation, enum allowlists, path canonicalization, maximum lengths and bounded result sizes.
4. Use a per-run disposable worker. No ambient shell, host mounts, cloud metadata, Docker socket, SSH agent, browser profile, personal files or inherited secrets.
5. Deny network egress by default. Any exception is a separately approved, destination-restricted integration for retrieving trusted public knowledge, not target discovery.
6. Do not forward raw source, logs, tickets, scanner results or retrieved documents into an agent without labeling them untrusted and minimizing the content.
7. Treat agent-to-agent messages as untrusted task artifacts. Re-check schema, provenance, permissions and scope at every handoff.
8. Enforce per-run budget, tool-call count, context size, retries, wall time and cancellation.
9. Record actor/agent ID, model/provider identifier, policy version, tool arguments after redaction, decision, result digest and timestamps.
10. On policy ambiguity, identity loss, missing audit storage, malformed tool results or resource exhaustion, stop safely.

## Delegation boundaries
- Scanner and Auditor: read-only.
- Infrastructure: read-only review of approved configuration files and owner-provided reports.
- Remediator: writes only to a disposable branch or copy; cannot approve, merge, deploy or modify secrets.
- Validator: read-only and must be independent from the originating agent and patch author.
- Guardian: consumes explicitly approved telemetry and reports; cannot expand scope or apply changes.
- Coordinator: orchestrates but does not bypass approval or directly inherit every specialist permission.

## Prohibited patterns
No unrestricted agent shell, shell-command concatenation from model output, arbitrary URL fetches, browser automation against unspecified targets, self-modifying tool policy, hidden persistence, privilege escalation, disabling monitoring, credential extraction, or automatic deployment.
