# Artifact integrity and signing

## SHA-256 receipt

```bash
sentinel-ai artifact-receipt findings.json --type normalized-findings --source-ref <immutable-commit> --output findings.receipt.json
sentinel-ai verify-receipt findings.json findings.receipt.json
```

A receipt detects byte changes only when the expected receipt itself is obtained from a trusted channel. It is unsigned and does not authenticate the producer. Do not describe it as a signature, provenance attestation or tamper-proof storage.

## Release signing policy

Production releases should be signed in CI with Sigstore Cosign (keyless OIDC where available, otherwise a protected KMS/HSM-backed key). Verify the signature and certificate identity/issuer against a pinned policy before installation. Keep signing credentials outside the source tree; require protected release environments and independent approval. This package documents the integration contract but does not bundle Cosign, generate signing keys or claim a signed release.
