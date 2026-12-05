# Cloudflare merge notes

## Changed and added

- Added verbatim `third_party/cloudflare-security-audit/` plus `LICENSE` and `VENDOR.md`.
- Added `adapters/cloudflare_to_sentinel.py` and `adapters/sentinel_to_cloudflare.py`.
- Added `sentinel_core/engine.py` and `sentinel_core/cloudflare_validation.py`.
- Added Cloudflare attribution in `THIRD-PARTY-NOTICES.md` and integration README.
- Updated root `SKILL.md` to v2.0.0 and the eight-phase governed lifecycle.
- Updated role contracts and workflows to map Scanner, Auditor, Independent Validator, Coordinator, Remediator and Guardian.
- Added ten `## Audit Profile (Cloudflare)` domain sections: AI/LLM, cloud/deployment, web protocol/auth, memory/binary, client-side, supply chain/release, RPC/messaging, resource exhaustion/availability, data isolation/lifecycle, and desktop/mobile/local IPC.
- Added the additive `verdict` bridge to the canonical finding schema.
- Updated README, architecture documentation, changelog, package version and manifest.

## Deliberate omissions

- No raw upstream repository metadata, `.git` directory, or unpinned upstream content was copied.
- Cloudflare phase prompts and CommonJS validators were not rewritten.
- No live probing, target execution, dependency installation, autonomous remediation, or second verifier was introduced.
- Sentinel's existing ten non-mapped domain playbooks were left untouched.
