# Cloudflare security-audit-skill compatibility

Canonical upstream: https://github.com/cloudflare/security-audit-skill

Sentinel adopts compatible defensive concepts: source-first review, explicit guidance/full-audit modes, authorization and sandbox gates, coverage-led phases, independent candidate validation, structured findings and evidence-bounded reporting.

## Upstream provenance

- Upstream license file fetched from `main`: MIT License.
- Upstream copyright statement: `Copyright (c) 2025-2026 Cloudflare, Inc.`
- Upstream `SKILL.md` fetched during this build and inspected; its content is not reproduced wholesale here.
- Upstream companion filenames were inventoried from its README.
- This release **does not vendor the entire upstream source tree**. Do not describe it as a complete copy or merged source distribution.

## Integration strategy

1. Keep the upstream skill in its own directory when full source is deliberately vendored.
2. Preserve the original LICENSE, attribution and all upstream notices.
3. Record exact commit SHA and file hashes at vendoring time.
4. Do not modify upstream files in place; place Sentinel extensions in separate files.
5. Resolve policy overlap in favor of stricter authorization, isolation, privacy and human approval.
6. Test behavior and schema compatibility before enabling orchestration.

## Upstream file inventory

The README identifies these paths; verify their existence and exact versions against upstream before vendoring:

- `LICENSE`
- `README.md`
- `skills/security-audit/SKILL.md`
- `skills/security-audit/RECONNAISSANCE.md`
- `skills/security-audit/HUNTING.md`
- `skills/security-audit/ATTACK-CLASSES.md`
- `skills/security-audit/MEMORY-SAFETY-AND-BINARY.md`
- `skills/security-audit/AI-AND-LLM.md`
- `skills/security-audit/WEB-PROTOCOL-AND-AUTH.md`
- `skills/security-audit/CLIENT-SIDE.md`
- `skills/security-audit/SUPPLY-CHAIN-AND-RELEASE.md`
- `skills/security-audit/CLOUD-AND-DEPLOYMENT.md`
- `skills/security-audit/PROTOCOLS-RPC-AND-MESSAGING.md`
- `skills/security-audit/RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`
- `skills/security-audit/DATA-ISOLATION-AND-LIFECYCLE.md`
- `skills/security-audit/DESKTOP-MOBILE-AND-LOCAL-IPC.md`
- `skills/security-audit/VALIDATION-AND-REPORTING.md`
- `skills/security-audit/report-schema.json`
- `skills/security-audit/validate-findings.cjs`
- `skills/security-audit/validate-findings.test.cjs`
- `skills/security-audit/validate-coverage-ledger.cjs`
- `skills/security-audit/validate-coverage-ledger.test.cjs`

## Compatibility matrix

| Upstream concept | Sentinel implementation |
|---|---|
| Source-first review | `SKILL.md`, `workflows/reconnaissance.md` |
| Six-stage audit workflow | Sentinel phases A-J with additional monitoring/approval stages |
| Coverage ledger | `schemas/coverage-ledger.schema.json`, `examples/coverage-ledger.example.json` |
| Independent validation | `agents/validator.md`, `workflows/independent-verification.md` |
| Findings schema | `schemas/finding.schema.json` |
| Sandboxed execution | `policies/sandbox.md` |
| Report generation | `workflows/reporting.md` |

Do not relax upstream safety rules for convenience. If full source is imported later, compare the current upstream version and resolve the stricter rule at each conflict.
