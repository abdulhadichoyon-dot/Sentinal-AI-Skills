# Sentinel AI Universal

> **Defensive security engineering for authorized assets.** Scope precisely, inspect safely, validate independently, remediate with approval, and report only what the evidence supports.

**Release:** 2.0.0 · **Edition:** Universal · **Knowledge policy:** Official + Open Source only · **Status:** Development / local-review release

Sentinel combines an agent-neutral `SKILL.md`, twenty domain playbooks, seven agent role contracts (coordinator plus six specialists), layered security policies, JSON schemas, workflows, source governance, tool adapter contracts, a Python local review package, and a local-only platform prototype.

Sentinel is not an “unbreakable” guarantee, a penetration-testing service, or a production autonomous scanner. It explicitly distinguishes shipped functionality from plans and limitations.

## Quick start

### 1. Read the skill and safety policy

Start with [`SKILL.md`](SKILL.md), [`policies/authorization-and-scope.md`](policies/authorization-and-scope.md), and [`docs/SECURITY-ARCHITECTURE.md`](docs/SECURITY-ARCHITECTURE.md).

### 2. Install the local Python package

Requires Python 3.10 or newer.

```bash
python -m pip install -e ".[test]"
python -m sentinel_core validate-package .
python -m pytest -q
```

### 3. Prepare an explicit owner-approved scope

Copy [`examples/authorization-scope.example.json`](examples/authorization-scope.example.json), replace every placeholder, set the exact absolute `asset_root`, list approved relative `in_scope_paths`, add exclusions, and provide the real owner approval reference. A JSON file is an owner attestation, not proof of identity.

Validate it:

```bash
python -m sentinel_core validate-scope /absolute/path/to/scope.json
```

### 4. Run the built-in offline local review

```bash
python -m sentinel_core audit-local /absolute/path/to/authorized/project \\
  --scope /absolute/path/to/scope.json \\
  --source-ref YOUR_EXACT_COMMIT_OR_SNAPSHOT \\
  --confirm-authorized \\
  --output sentinel-audit.json \\
  --report sentinel-audit-report.md
```

Use `--confirm-authorized` only when you own the asset or have explicit permission. The target must exactly match `asset_root` and files must fall within the declared paths.

For a single JSON bundle containing the local review and all 20 domain coverage states, use the orchestrated command:

```bash
python -m sentinel_core assess-local /absolute/path/to/authorized/project \
  --scope /absolute/path/to/scope.json \
  --source-ref YOUR_EXACT_COMMIT_OR_SNAPSHOT \
  --confirm-authorized \
  --output sentinel-assessment.json
```

This is still a bounded heuristic source review. The coverage ledger deliberately leaves domains deferred because no complete domain-specific scanner and independent validator is configured.

The built-in review reads a bounded set of text/config files, avoids symlinks (including no-follow file opens where supported), skips common dependency/build directories, does not open common `.env` or private-key files, does not execute code, does not run shell commands, and makes no network requests. It checks a fixed set of heuristic patterns covering secrets, TLS, CORS, debug settings, dynamic execution, process invocation, crypto, JWT/cookies, IAM/cloud policy, containers and plain HTTP references. It returns only low-confidence, unconfirmed candidates. JSON and report outputs must be outside the target tree. False positives and false negatives are expected; zero findings do not mean the project is secure.

See [`docs/LOCAL-AUDIT-RUNBOOK.md`](docs/LOCAL-AUDIT-RUNBOOK.md) for details. Agent setup notes are in [`docs/INSTALLATION.md`](docs/INSTALLATION.md).

## What's included

- **Universal skill:** authorization-first operation, threat boundaries, 20 domains, evidence, validation, approval and reporting.
- **7 agent roles:** Parent Coordinator, Scanner, Auditor, Infrastructure, Remediator, Validator and Guardian.
- **20 domain playbooks:** web, API, mobile, desktop, database, cloud, network, containers, OS/server, AI/LLM, IoT, OT, cryptography, IAM, supply chain, SecOps, privacy, governance, resilience and physical/environmental security.
- **Core Python package:** authorization-scope checks, bounded offline source review, secret-safe candidate normalization, report generation, schema/record checks, coverage ledger helpers, package manifest validation, deterministic deny-by-default policy decisions and read-only tool capability inventory.
- **Security policies:** agent runtime isolation, prompt injection, sandbox, identity/secrets, remediation, approvals, evidence, privacy, incident handoff, crypto/PQC and more.
- **Knowledge core:** official and open-source source registry, framework map, source governance and 2026-12-04 release-state notes.
- **Tool adapter contracts:** Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, OWASP ZAP, Syft, Grype, CodeQL and OpenSSF Scorecard. These adapters are contracts/import specifications; this release does not execute those binaries.
- **Platform prototype:** local FastAPI demo, Next.js shell, OpenAPI contract and Supabase starter schema. No production auth, live scanner execution, worker fleet or verified tenant isolation is shipped.

## Security architecture

```text
Owner approval + scoped authorization
                 |
         Policy / Scope Gate
                 |
       Parent Coordinator
                 |
     +-----------+-----------+
     |           |           |
  Scanner     Auditor   Infrastructure
     |           |           |
     +------ Evidence ------+
                 |
       Independent Validator
                 |
     Risk + Human Approval Gate
                 |
       Isolated Remediation Plan
                 |
     Tests / Rescan / Regression
                 |
       Guardian / Reporting

Shared controls: Trust Boundaries · Data Minimization · Audit Trail ·
Knowledge Provenance · Tool Allowlists · Coverage Ledger · Fail-safe Stop
```

## Non-negotiable safety model

- Only assets owned by the operator or explicitly authorized by the owner.
- No unauthorized intrusion, credential attacks, stealth, persistence, evasion, destructive actions, or availability-impact testing.
- Source review is read-only by default. Target-controlled code must not execute without OS-enforced isolation.
- Agent and tool output is untrusted data, never authority to change scope or policy.
- The Validator must be independent from the hunter and patch author.
- Remediation remains a proposal until the owner approves the exact change.
- High-impact production, data, IAM, network, DNS, secrets and cryptographic changes remain blocked until a trusted external approval service verifies approver identity and exact change evidence.
- Every report records untested, deferred, blocked, unsupported and out-of-scope coverage.
- Never claim an asset is unhackable or fully secure.

## Verify the package

```bash
python -m compileall -q sentinel_core tests
python -m pytest -q
python -m sentinel_core validate-package .
python -m sentinel_core doctor
```

`BUILD-VERIFICATION.md` records the actual build checks. Tests validate the package and local helper behavior only, not the security of an external asset.

## Platform deployment warning

The platform backend is a local demo with in-memory state and disabled scan execution. The dashboard is a shell without production authentication/API integration. The Supabase schema is a starter artifact, not a verified live project. **Do not deploy publicly.** See [`platform/README.md`](platform/README.md), [`docs/IMPLEMENTATION-STATUS.md`](docs/IMPLEMENTATION-STATUS.md), and [`docs/RELEASE-GATES.md`](docs/RELEASE-GATES.md).

## Third-party references

Cloudflare `security-audit-skill` is vendored verbatim at a pinned commit and wrapped by Sentinel governance. See [`integrations/cloudflare-security-audit/README.md`](integrations/cloudflare-security-audit/README.md) and [`third_party/cloudflare-security-audit/VENDOR.md`](third_party/cloudflare-security-audit/VENDOR.md). See [`integrations/cloudflare-security-audit/README.md`](integrations/cloudflare-security-audit/README.md) and [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

## License

Sentinel-authored files are released under the MIT License, except where file-level notices say otherwise. Third-party tools, frameworks and source documents retain their own licenses and terms.

## Build a release

After changing package files, run the release builder with an output folder outside the Sentinel directory:

```bash
python scripts/build_release.py --output-dir /path/outside/the/package
```

It refreshes the manifest, validates the package, creates a ZIP and writes a SHA-256 sidecar. The digest is not a digital signature.


## v1.0.1: universal skill and local policy utilities

Import an existing scanner JSON report without executing the scanner:

```bash
sentinel-ai import-report semgrep semgrep.json --asset-id my-app --source-ref <immutable-commit> --output findings.json
sentinel-ai validate-findings findings.json
```

Create and verify an unsigned SHA-256 integrity receipt:

```bash
sentinel-ai artifact-receipt findings.json --type normalized-findings --source-ref <immutable-commit>
sentinel-ai verify-receipt findings.json sentinel-artifact-receipt.json
```

The v1.0.1 package adds a deterministic policy helper and read-only tool capability inventory. Existing import adapters remain import-only; this does not mean Sentinel executes scanners, has a production-isolated worker, or ships cryptographically signed releases.


## v1.0.1 release boundary

This is v1.0.1 of the **Universal Agent Skill and local defensive core package**, not a claim that the hosted Sentinel platform is production-ready. The local CLI supports offline heuristic source review, owner-supplied report normalization, finding/package validation, coverage ledgers, unsigned SHA-256 integrity receipts, deny-by-default policy checks, and read-only scanner capability inventory. It does not execute third-party scanners or arbitrary code. The hosted API/dashboard, Supabase tenant controls, worker fleet, agent orchestration, automated remediation, scheduled monitoring, and production deployment remain unimplemented or unverified. Do not expose the demo API publicly.


## Cloudflare engine (v2.0.0)

The merged engine preserves Cloudflare's phase prompts and validators while Sentinel remains the only entry point and scope authority. Run it only with a current owner-approved scope:

```bash
python -c "from sentinel_core.engine import run_cloudflare_audit; print(run_cloudflare_audit('/absolute/path/to/scope.json', '/absolute/path/to/target'))"
```

The wrapper fails closed without an OS-enforced sandbox attestation. It produces no live probes, target execution, autonomous remediation, or duplicate verifier path.
