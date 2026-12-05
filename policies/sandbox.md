# Sandbox Policy

No target-controlled code may execute unless isolation is enforced by the host/runtime, not merely promised by the agent.

## Required properties
- Disposable container or VM per run/job with non-root identity.
- No host sockets, container runtime socket, SSH agent, browser profile, home directory or production mounts.
- No cloud metadata access and no ambient credentials.
- Explicit minimal filesystem: target read-only, toolchain read-only, scratch writable and size-limited.
- Network egress denied by default; local fixture access only when required and explicitly configured.
- Empty environment populated only from an allowlist.
- Pinned dependencies, tool binaries, rulesets and vulnerability database snapshots.
- CPU, memory, process count, wall time, disk, output and file-count budgets.
- Output validation, secret redaction, provenance recording and cleanup.

If any required property is missing, mark the check `blocked` and provide a local static-review alternative. Never weaken the sandbox to make a tool succeed. The built-in v1.0.1 local heuristic scanner is read-only and does not execute project code, but it is not a substitute for an enforced sandbox when running external tools or tests.
