# Local Audit Runbook

The built-in local review is deliberately small and conservative. It reads authorized text files, applies a fixed set of heuristics, and writes candidate records. It does not execute target code, install tools, fetch packages, contact websites, or run network scans.

## 1. Prepare a scope record

Copy `examples/authorization-scope.example.json` and replace every placeholder. Set `asset_root` to the exact existing directory. `in_scope_paths` must list approved relative path prefixes. Add exclusions. The owner and authorizer fields are owner attestations; Sentinel cannot independently prove identity from a JSON file.

## 2. Validate the scope

```bash
python -m sentinel_core validate-scope /path/to/scope.json
```

The scope must be current, include a timezone, have a non-placeholder authorization reference, and include allowed paths and methods.

## 3. Run the local review

```bash
python -m sentinel_core audit-local /absolute/path/to/project \\
  --scope /path/to/scope.json \\
  --source-ref YOUR_EXACT_COMMIT_OR_SNAPSHOT \\
  --confirm-authorized \\
  --output sentinel-audit.json \\
  --report sentinel-audit-report.md
```

Only use `--confirm-authorized` when you own the asset or have explicit permission. The target path must exactly equal the scope's `asset_root`. The command does not execute project files.

## 4. Understand output

- Every match is `candidate`, low-confidence, and has no severity.
- Sensitive key and environment files are reported by filename only; their content is not opened.
- Files under common dependency/build directories and symlinks are excluded. The scope JSON itself is excluded if stored inside the target.
- JSON and Markdown output paths must be outside the target tree; this prevents accidental overwriting of assessed source files.
- Resource bounds are 5,000 in-scope files, 1 MiB per text file, and 50 MiB total file content. Oversized, unreadable and non-UTF-8 files are listed as skipped warnings.
- All 20 domains remain `deferred` in the local audit ledger; the heuristic engine does not claim domain-level coverage or decide that a domain is not applicable.
- A zero-candidate run is not a clean bill of health.
- A domain is not considered fully covered by a heuristic scan.

## 5. Next steps

Have an independent reviewer inspect each candidate, map it to the actual security property, and decide whether it is valid. Use pinned specialist tools only in an approved isolated worker. Record all skipped checks. Any proposed code change needs owner approval, an isolated branch, regression tests and independent verification.

## Heuristic rule families

The current local rules cover credential-like assignments and sensitive file presence, TLS verification and legacy protocol settings, wildcard CORS, debug mode, dynamic execution, shell-enabled process calls, legacy hash primitives, JWT verification flags, cookie security flags, wildcard IAM/public cloud policy patterns, privileged/root/hostPath/floating-tag container settings, and plain HTTP references. Rules are intentionally syntactic and may miss context, aliases, framework defaults, generated configuration and runtime overrides. A match is only a review lead.

## Capability inventory and policy checks

List whether selected scanner executables are present without running them:

```bash
sentinel-ai doctor
```

A present executable is not automatically trusted, correctly configured, current, or safe to run. This release deliberately does not execute scanner binaries.

Evaluate a proposed action against the active owner-attested scope:

```bash
sentinel-ai policy-check /absolute/path/to/scope.json source_read
sentinel-ai policy-check /absolute/path/to/scope.json apply_patch
```

Read-only actions are allowed only when the exact method appears in the active scope. High-impact changes return `approval_required` unless a complete approval envelope is supplied through a trusted external integration. The CLI does not provide an authenticated approval service. Never treat a locally edited JSON field as proof of approver identity or a valid cryptographic signature.


For high-impact actions such as `apply_patch`, `deploy` or `database_migration`, `policy-check` intentionally returns `approval_required`. The local package cannot authenticate an approver or verify a signature. Do not treat a model statement, JSON boolean or manually edited approval record as authorization.
