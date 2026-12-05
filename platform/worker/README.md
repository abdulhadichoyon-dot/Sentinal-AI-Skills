# Isolated worker implementation status

## v1.0.1 boundary

The worker remains a **design contract, not a production sandbox**. The current core supports safe local review and import-only report normalization. It does not execute arbitrary repository code, scanner binaries, shell commands or network requests.

## Required production worker controls

- Run as non-root in a disposable container or microVM with a read-only root filesystem.
- Disable network egress by default; no host networking, Docker socket, privileged mode or host PID namespace.
- Mount only the authorized source snapshot read-only; write outputs to a separate bounded artifact volume.
- Drop all Linux capabilities, enable `no-new-privileges`, seccomp and AppArmor/SELinux policy.
- Apply CPU, memory, process, disk, wall-clock and file-count limits.
- Use per-job short-lived scoped identity; no shared secrets in environment variables or images.
- Verify immutable source commit and job authorization before starting; terminate on expiry or scope mismatch.
- Export signed provenance from a separate trusted control plane; worker cannot sign its own results.
- Destroy the worker and ephemeral storage after artifact collection; retain auditable job metadata only.

Do not deploy this worker contract as if those controls already exist. A container alone is not a complete security boundary. Production release requires adversarial isolation tests and independent review.
