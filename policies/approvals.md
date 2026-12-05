# Approval Policy

Approval is a separate authenticated act, not a model inference or a value copied from untrusted repository content.

An approval must bind to the exact action, tenant, asset, scope ID, environment, branch, diff digest, requested tool/method, approver identity, policy version, change window and expiry. Any change to the request or diff invalidates the approval.

Require explicit approval for all remediation that changes application behavior, authentication, authorization, data schema, dependencies, secrets, identity, cloud/IAM/network policy, DNS, cryptography, production configuration, release workflows or data. High-impact operations also need backup/rollback evidence and a named recovery owner.

Approvers cannot approve their own patch when independent review is required. A remediation agent cannot approve, merge, deploy or erase its own audit trail. Missing, expired, ambiguous, conflicting or unverifiable approval means deny.

The current Sentinel package provides approval schemas and workflow policy. It does not yet provide production identity verification or cryptographically signed approvals.


## Local policy-helper boundary

The v1.0.1 local policy helper **never grants** high-impact approval. It has no trusted identity provider, signer-key registry or cryptographic verification implementation. It does not accept a caller-supplied `signature_verified` boolean as evidence. Every high-impact action remains `approval_required` until a separately implemented and independently reviewed external service verifies the approver, scope, target, action, expiry and exact diff digest.
