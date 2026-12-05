# Sentinel AI Roadmap

## v1.0.1 — Universal skill and local core release

Released package baseline: agent-neutral skill, 20 domain playbooks, seven agent role contracts, security policies, schemas, workflows, knowledge governance, bounded offline local source review, report import normalization, coverage ledger, package validation, artifact integrity receipts, deny-by-default local policy helper, read-only scanner capability inventory, and local orchestration bundle.

## Post-v1.0.1 — Production platform programme

These are future milestones, not shipped features or promised release dates. Each requires implementation, automated tests, deployment-specific security review and independent evidence.

1. **Enforced agent runtime:** isolated identities, policy gateway, scoped tool capabilities, prompt-injection test harness and signed task provenance.
2. **Verified scanner workers:** pinned and verified scanner binaries, disposable OS-enforced sandbox, network-deny policy, resource limits, artifact quarantine and worker escape testing.
3. **Hosted identity and tenancy:** production authentication/MFA, server-side authorization, tenant isolation tests across database/queue/object storage/cache/logs, rate limits and recovery.
4. **Controlled remediation:** patch proposals, branch-based changes, authenticated approvals, deterministic diff checks, independent validation and tested rollback.
5. **Operational monitoring:** authorized telemetry connectors, scheduled checks, alert delivery, incident workflows, kill switch and disaster recovery.
6. **Independent assurance:** external security review, threat-model validation, authorized assessment of the hosted service, supply-chain provenance, signed releases and remediation of audit findings.

No production-readiness claim is allowed until all applicable `docs/RELEASE-GATES.md` checks are evidenced and independently reviewed.
