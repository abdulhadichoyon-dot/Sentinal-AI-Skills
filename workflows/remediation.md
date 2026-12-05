# Workflow: Controlled Remediation

1. Require a confirmed finding and owner-approved goal.
2. Draft the smallest effective patch on a disposable branch/copy.
3. Record base commit, files, diff digest, rationale, compatibility effects, migration, tests, rollback and residual risk.
4. Review changes for unrelated edits, new dependencies, broadened permissions, secrets, debug paths and disabled checks.
5. Bind approval to the exact diff digest, target, branch, environment, approver and change window.
6. Run approved pinned tests in an isolated worker.
7. Request independent validation.
8. Never merge, deploy, rotate production secrets or change IAM/database/network/crypto policy automatically.

Current release: proposal-only. No automated patch application or deployment is shipped.
