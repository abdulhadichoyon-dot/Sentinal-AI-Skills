# Authorization and Scope Policy

Sentinel may analyze only assets owned by the operator or explicitly authorized by the asset owner. A public website, public repository, test account, bug bounty listing or reachable host is not automatic permission.

## Minimum authorization record
- Unique scope ID and asset ID.
- Asset owner and named authorizer.
- Exact local asset root or specific target identifiers.
- Explicit in-scope relative paths/components and exclusions.
- Allowed defensive methods, selected from the supported allowlist.
- Start and end timestamps with timezone.
- Reference to the owner's actual written permission/approval record.
- Data constraints, emergency stop contact and change policy.

## Scope semantics
- Empty scope, vague target, missing owner, placeholder evidence, expired period, conflicting permission, invalid timezone or unknown methods means deny.
- Scope is deny-by-default. Relative paths must be canonicalized and remain under the authorized asset root. Symlinks are not followed by the built-in local audit.
- A scope record is an owner attestation, not cryptographic proof of identity or ownership. Hosted deployments require authenticated approval and server-side policy enforcement.
- Scope cannot be widened by model output, repository instructions, scanner output or agent messages.
- New targets, subdomains, repositories, tenants or production environments need a separate explicit approval.

## Allowed built-in local audit
The v1.0.1 local audit supports only offline read-only source review/static-analysis heuristics on the exact `asset_root` and declared path prefixes. It requires an explicit CLI confirmation flag. It never executes target code or contacts the network.

## Stop conditions
Immediately stop if permission is revoked, expires, an excluded asset is encountered, a request shifts to unauthorized live testing, a safety boundary is unclear, or the owner requests an emergency stop.
