# Import-only scanner adapters

Sentinel v1.0.1 supports bounded JSON imports for Semgrep, Gitleaks, OSV-Scanner, Trivy and Checkov. These adapters do not execute scanners or access the network.

```bash
sentinel-ai import-report semgrep semgrep.json --asset-id my-app --source-ref <immutable-commit> --output findings.json
sentinel-ai import-report gitleaks gitleaks.json --asset-id my-app --source-ref <immutable-commit>
sentinel-ai validate-findings findings.json
```

Treat reports as untrusted input. Import only reports generated for assets within the owner's authorization. Imported records are low-confidence candidates, not confirmed vulnerabilities. Do not paste raw secret values into tickets or model prompts. Gitleaks secret-bearing fields are ignored. Input size is capped at 10 MiB; symlink report files are rejected.

Supported adapters: `semgrep`, `gitleaks`, `osv-scanner`, `trivy`, `checkov`. Other formats are rejected rather than guessed. Tool execution, installation, updates, network calls and signature verification are outside this import-only layer.
