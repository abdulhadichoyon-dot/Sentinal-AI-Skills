# Secure Remediation Policy

## Remediation is a privileged change
A finding does not automatically authorize a code or infrastructure change. Remediation starts only after owner approval of an exact proposed diff and impact plan.

## Required proposal contents
- Finding IDs and the security property being restored.
- Exact base commit, branch/copy, files and patch digest.
- Minimal change rationale and rejected alternatives.
- Compatibility, migration, performance and privacy effects.
- Unit, integration, regression and security tests that exercise the property.
- Rollback steps and owner for recovery.
- Residual risk, assumptions and required operational steps.

## Safe change sequence
1. Preserve a clean source snapshot and record the base source ref.
2. Create a separate branch or disposable copy with no production credentials.
3. Apply the smallest effective patch. Do not mix unrelated formatting or refactoring.
4. Review the diff for secrets, new dependencies, changed permissions, widened network access, debug settings and unrelated modifications.
5. Run only pinned tests in an approved isolated worker with bounded resources.
6. Re-run the original detection and relevant regression suite.
7. Ask an independent Validator to review the exact diff and resulting source ref.
8. Bind human approval to the patch digest, target, branch, environment and change window. Any change invalidates approval.
9. Promote only through the owner's existing reviewed release process.
10. Monitor the relevant property and document rollback readiness.

## Approval classes
- Reversible local documentation/test-only changes: may be prepared automatically, but owner review is still expected before merge.
- Application behavior, authentication, authorization, dependency or API changes: explicit code-owner approval.
- Production, database schema/data, identity provider, credentials, certificates, cryptographic algorithm, IAM, network policy, DNS, billing or deployment pipeline changes: explicit owner approval, change window, backup/rollback and independent review.

Sentinel v1.0.1 does not implement autonomous patch application, merging or deployment. Its remediation workflow is a policy and planning contract only.
