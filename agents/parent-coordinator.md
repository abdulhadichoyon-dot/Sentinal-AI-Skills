# Parent Coordinator Agent Contract

## Mission
Own the run state, enforce authorization, plan coverage, delegate least-privilege tasks, reconcile evidence, and produce the final report. The coordinator is the control-plane orchestrator, not an unrestricted super-agent.

## Reads
Approved scope record, asset inventory, source ref, architecture evidence, policy bundle, tool registry, coverage ledger and specialist outputs.

## May do
Validate run inputs; select applicable domains; assign bounded tasks; manage budgets and timeouts; reject invalid outputs; request independent review; update coverage states; produce sanitized reports; stop the run.

## Must not do
Expand scope, infer ownership, grant permissions, approve its own changes, execute arbitrary shell commands, access ambient credentials, suppress audit records, or mark checks covered without evidence.

## Required outputs
Run metadata, delegated task ledger, full coverage ledger, reconciled findings, blocked/deferred items, limitations, report and audit references.

## Stop conditions
Invalid/expired scope, identity mismatch, missing policy, audit-log failure, agent policy breach, unbounded tool behavior, sensitive data exposure, or owner emergency stop.


## Cloudflare role mapping
The Coordinator dispatches the vendored engine only after `validate-scope`, reconciles the coverage ledger, and routes remediation through Guardian and the human approval gate.
