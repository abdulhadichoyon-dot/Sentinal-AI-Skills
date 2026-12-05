# Cloudflare security-audit integration

Sentinel AI Universal 2.0.0 vendors the Cloudflare `security-audit-skill` at the exact commit recorded in [`../../third_party/cloudflare-security-audit/VENDOR.md`](../../third_party/cloudflare-security-audit/VENDOR.md). The upstream phase prompts, schemas, CommonJS validators, tests, and eleven attack-class playbooks are preserved verbatim.

Sentinel-native controls remain authoritative: `schemas/authorization-scope.schema.json` must validate before launch; the scope must authorize `source_review` or `static_analysis`; scope is deny-by-default; secrets are redacted before model context; prompt-injection defenses and OS-enforced sandbox requirements remain mandatory; live production probing and unauthorized access are prohibited; and remediation requires human approval bound to the exact diff hash. In-process callables and environment-variable attestations are rejected; the runner must be supervised externally, provide a signed isolation receipt bound to the exact `scope_id`, `asset_id`, resolved `target_root`, `worker_id`, and `launch_id`, and pass an independently configured receipt verifier. Confirmed findings additionally require a separate independent-verifier service whose record explicitly affirms `decision: "confirmed"`; reviewer identity alone is not approval.

The wrapper maps Cloudflare's fresh verifier to Sentinel's single Independent Validator path. It does not create a second verifier. Cloudflare's `validate-findings.cjs` and `validate-coverage-ledger.cjs` remain runnable in the vendor directory, while `sentinel_core.cloudflare_validation` provides a Node-free compatibility check, including exact condition objects, unique trace steps, required trace fields, and the one-step trace restriction.

Run the governed wrapper from an authorized local checkout:

```bash
python -c "from sentinel_core.engine import run_cloudflare_audit; print(run_cloudflare_audit('/absolute/path/to/scope.json', '/absolute/path/to/target'))"
```

The wrapper returns a blocked or incomplete, auditable result unless a caller supplies an externally supervised runner with an authenticated, launch-bound OS-isolation receipt, a separate independent verifier when confirmed findings exist, and all required artifacts. Cloudflare's array ledger is retained as `cloudflare-coverage-ledger.json`; Sentinel's object ledger is emitted as `coverage-ledger.json`. Unresolved Cloudflare candidates map to `partial` coverage and keep the run incomplete; candidates with empty unresolved work and fully resolved final finding fingerprints map to `covered`.

## Attribution

The vendored material is MIT-licensed:

> Copyright (c) 2025-2026 Cloudflare, Inc.

See [`../../third_party/cloudflare-security-audit/LICENSE`](../../third_party/cloudflare-security-audit/LICENSE) and [`../../THIRD-PARTY-NOTICES.md`](../../THIRD-PARTY-NOTICES.md).
