# Cloudflare security-audit integration

Sentinel AI Universal 2.0.0 vendors the Cloudflare `security-audit-skill` at the exact commit recorded in [`../../third_party/cloudflare-security-audit/VENDOR.md`](../../third_party/cloudflare-security-audit/VENDOR.md). The upstream phase prompts, schemas, CommonJS validators, tests, and eleven attack-class playbooks are preserved verbatim.

Sentinel-native controls remain authoritative: `schemas/authorization-scope.schema.json` must validate before launch; scope is deny-by-default; secrets are redacted before model context; prompt-injection defenses and OS-enforced sandbox requirements remain mandatory; live production probing and unauthorized access are prohibited; and remediation requires human approval bound to the exact diff hash.

The wrapper maps Cloudflare's fresh verifier to Sentinel's single Independent Validator path. It does not create a second verifier. Cloudflare's `validate-findings.cjs` and `validate-coverage-ledger.cjs` remain runnable in the vendor directory, while `sentinel_core.cloudflare_validation` provides a Node-free compatibility check.

Run the governed wrapper from an authorized local checkout:

```bash
python -c "from sentinel_core.engine import run_cloudflare_audit; print(run_cloudflare_audit('/absolute/path/to/scope.json', '/absolute/path/to/target'))"
```

The wrapper returns a blocked, auditable result unless a caller supplies an approved engine runner and an explicit OS-enforced sandbox attestation.

## Attribution

The vendored material is MIT-licensed:

> Copyright (c) 2025-2026 Cloudflare, Inc.

See [`../../third_party/cloudflare-security-audit/LICENSE`](../../third_party/cloudflare-security-audit/LICENSE) and [`../../THIRD-PARTY-NOTICES.md`](../../THIRD-PARTY-NOTICES.md).
