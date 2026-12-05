# Build Verification — Sentinel AI Universal 1.0.1

## Release identity

- Product artifact: Universal Agent Skill + local defensive core package
- Version: 1.0.1
- Scope: offline/local utilities and skill package; hosted platform remains a demo prototype
- Knowledge policy: official and open-source sources only
- Manifested source files: 163

## Verification commands and results

The root test suite includes the platform API tests. The separate backend result is a subset, not additive.

| Check | Result | Meaning |
|---|---|---|
| `python -m pytest -q` from package root | **55 passed** | Complete local suite: core behavior, policy fail-closed rules, schemas, knowledge crosswalks, runbook, CLI and demo API |
| `python -m pytest -q` from `platform/backend` | **9 passed** | API scope validation, demo acknowledgement and disabled-execution behavior; subset of root suite |
| Python compile check | **Passed** | `sentinel_core`, tests and FastAPI demo source compile |
| JSON Schema check + fixture validation | **Passed** | 12 schemas are valid; local schema references resolve; shipped JSON examples and the 49-record knowledge registry validate |
| Knowledge catalog consistency | **Passed** | 49 source records; 20 domain maps; all 49 distinct source IDs referenced by the primary registry resolve; all 39 framework-crosswalk source IDs resolve across 10 maps |
| OpenAPI and tool-registry YAML parse | **Passed** | YAML syntax and selected core vocabulary checked; this is not a live API conformance test |
| Package manifest | **Passed** | 163 source files; paths, sizes and SHA-256 hashes match; unexpected files and symlink entries are rejected |
| `sentinel-ai validate-package .` | **Passed** | Local package structure, manifest and source-catalog references validate |
| Wheel build/install/import smoke test | **Passed** | Python wheel built, installed into an isolated target directory and imported as version 1.0.1 |
| `sentinel-ai doctor` | **Passed** | Read-only capability inventory only; no scanner binary was executed |
| ZIP integrity | **Passed** | Archive members decompress without error |
| SHA-256 sidecar | **Passed** | Archive digest matches sidecar; this detects byte changes but is not a digital signature or publisher authentication |

## Tool availability observed

No Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, CodeQL CLI or OWASP ZAP executable was found in the build environment (0 of 7 detected). No scanner execution was attempted. Open-source tool catalog entries without pinned exact versions remain marked `unknown` and must not be executed until separately pinned and verified.

## Frontend verification

The Next.js production build was attempted but could not run because frontend dependencies were not installed (`next: not found`). No frontend production build success is claimed. A dependency lockfile and reproducible frontend build still need to be established.

## Not verified / not shipped

- Production authentication, MFA, organization identity and cryptographic approval verification
- Production multi-tenant isolation against a live Supabase project
- Runnable isolated worker, scanner binary execution, sandbox escape testing or job queue
- Hosted API persistence, rate limiting, production CORS/CSRF/session hardening and deployment
- Frontend production build, dependency audit and accessibility/security review
- Automated remediation, merge/deploy/rollback automation or continuous monitoring
- Live knowledge refresh, digests for every exact remote source artifact, signed knowledge bundles or signed release provenance
- Independent external security audit of Sentinel or of any target asset
- Host-specific Antigravity installation/conformance testing

## Release statement

This is a v1.0.1 release of the Universal Agent Skill and local defensive core package. It is **not** a production-ready hosted security platform and does not guarantee that any asset is secure or unbreakable. Do not expose the demo API publicly. See `docs/IMPLEMENTATION-STATUS.md` and `docs/RELEASE-GATES.md`.
