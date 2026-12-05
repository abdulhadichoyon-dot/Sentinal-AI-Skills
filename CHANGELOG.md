# Changelog

## 2.0.0 follow-up hardening

- Bind sandbox receipts to the authorized scope, asset, target, worker, and launch; require an affirmative independent decision for confirmed findings.
- Match Cloudflare conditions and traces exactly, including allowed condition kinds, unique objects, required fields, and one-step trace rules.
- Convert fully resolved candidate coverage to covered while retaining partial state for unresolved candidates; add regressions for every reported finding.
- Require authenticated external receipt verification and a distinct independent-verifier service; runner output cannot establish either trust claim.
- Require confirmed export conditions and caller-supplied ordered traces for multi-location findings; validate both through the Node-free contract bridge.
- Map unresolved Cloudflare candidate units to partial coverage and propagate incomplete upstream runs instead of claiming completion.

## 2.0.0 hardening follow-up

- Reject in-process and environment-only sandbox attestations; require an externally supervised isolation receipt.
- Enforce source/static authorization, artifact completeness, strict Cloudflare validation, independent verification provenance, and covered-unit evidence.
- Preserve source locations with redacted evidence, require details for reverse exports, ship the `adapters` package, and separate upstream array and Sentinel object coverage ledgers.

## 2.0.0 — Governed Cloudflare audit engine

- Vendored Cloudflare `security-audit-skill` at pinned commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8` with MIT attribution.
- Added scope-gated engine wrapper, two-way schema adapters, and Node-free Cloudflare artifact validators.
- Unified Cloudflare fresh verification with Sentinel's single Independent Validator.
- Added eight-phase lifecycle, ten Cloudflare domain profiles, verdict/remediation-state governance, carry-forward requirements, and merge notes.

## 1.0.1 — Verification and policy hardening

Prior release history remains below.
## 1.0.1 — Verification and policy hardening

- Removed the unsafe local self-asserted approval path. High-impact actions now remain blocked until an external trusted service verifies approver identity and the exact diff-bound approval.
- Aligned the demo API method/domain vocabulary with the core scope and 20-domain taxonomy; rejected path traversal, empty domain sets and runs without source-review authorization.
- Hardened package validation and release building to ignore generated Python build metadata while still checking manifest counts and rejecting symlink entries.
- Made report/receipt/doctor outputs exclusive-create files so CLI runs cannot silently overwrite an existing artifact or follow a final-component output symlink.
- Made the documented, CI and contributor test command run the complete pytest suite; added all test dependencies to the optional test extra.
- Aligned the draft API approval schema with diff-bound signed approval envelopes and updated current-version documentation labels.


## 1.0.0 — Universal Skill and Local Core Release

- Consolidated the Universal defensive skill, 20 domain playbooks, 7 agent role contracts, policies, schemas, workflows and knowledge governance into a stable 1.0.0 package.
- Added deterministic deny-by-default action policy evaluation for bounded local actions and human-approval-gated high-impact actions.
- Added read-only environment capability inventory for selected security tools; it does not execute them.
- Added policy and capability tests.
- Clarified the release boundary: v1.0.0 applies to the skill/local core package, not to the hosted platform, worker fleet or production autonomous scanner.
- Preserved explicit limitations around production authentication, tenant isolation, scanner execution, remediation, monitoring and independent security audit.

## 0.5.0 — Report Imports and Artifact Integrity

- Added import-only scanner report adapters and unsigned SHA-256 integrity receipts.
- Added artifact and input size bounds and additional tests.

## 0.4.0 — Defensive Local Review Engine

- Added bounded offline local source-review heuristics and platform prototype.
- Added path/symlink protections, scope checks and coverage ledger.


## 1.0.1 review hardening

- Added curated official/open-source source metadata with version state, license notes, retrieval time, review state and domain applicability.
- Added a strict source-registry JSON Schema and cross-reference integrity checks.
- Reclassified NIST SP 800-34 Rev. 1 as withdrawn historical context and removed an unresolved OT backup source identifier.
- Updated OT, incident-response, business-continuity and physical-security crosswalk references.
- Clarified that source metadata is a dated manual snapshot, not an automated feed, signature check or license opinion.
