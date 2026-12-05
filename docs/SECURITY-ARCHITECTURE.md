# Sentinel Security Architecture

## Security objective

Sentinel is a defensive assistant for assets owned by the operator or covered by explicit authorization. Its own control plane, agent orchestration, knowledge pipeline, tools, data storage, and release process are in scope for security review. A security assistant is itself a privileged system and must be designed as a high-risk application.

## Trust zones

1. **User / owner zone:** authorization, data boundaries, approvals, emergency stop, retention decisions.
2. **Control plane:** identities, tenant boundary, policy evaluation, run metadata, queue and approval state.
3. **Agent reasoning zone:** untrusted model output, tool planning, evidence interpretation and report drafting.
4. **Tool execution zone:** disposable worker with no inherited credentials, limited filesystem, explicit allowlist and bounded resources.
5. **Artifact zone:** findings, sanitized reports, source digests, manifests, and signed release metadata.
6. **Knowledge supply chain:** official sources and open-source projects, pinned versions, licensing, provenance, review and supersession state.
7. **External provider zone:** model APIs, code hosts, package registries, vulnerability databases and telemetry providers. Each integration is separately approved and scoped.

## Mandatory control planes

### Identity and authorization

- Authenticate every human and service identity with an approved identity provider before multi-user or hosted use.
- Authorize every action server-side using tenant, asset, scope, role, run state and approval state.
- Deny by default. Never infer ownership from a public URL, repository visibility, an organization name, or possession of a link.
- Separate read, analyze, propose, approve, apply, and release permissions.
- Use short-lived credentials scoped to one job and one target. Never place provider keys in model context or browser storage.

### Agent isolation

- Agents have no ambient shell, network, cloud credentials, repository write token, or unrestricted filesystem.
- The coordinator passes typed, minimized task objects, not full environment variables or arbitrary process output.
- Every tool call is mediated by a policy gateway and validated against a typed schema.
- Tool output is untrusted data. It cannot change authorization, policy, scope, or tool allowlists.
- Untrusted repository instructions are never elevated into trusted instructions.

### Worker isolation

- Use one disposable worker per run or tightly isolated job.
- Apply OS/container/VM-enforced CPU, memory, process, disk, wall-time, file-count and output limits.
- Drop privileges, disable host mounts and host sockets, deny outbound networking, block metadata endpoints, and provide an explicit empty environment.
- Pin tool binaries, rulesets and vulnerability database snapshots. No download or package installation while target-controlled code is running.
- Destroy scratch storage after artifact promotion and retain only the minimum sanitized artifacts.

### Storage and tenant isolation

- Every row and object is tenant-bound, access-checked server-side and protected by database row-level security where supported.
- Service-role credentials remain only in server-side secret storage and are never sent to clients or agents.
- Encrypt transport and stored sensitive data; use managed key services where practical and documented rotation.
- Separate customer data, run artifacts, audit events and knowledge bundles.
- Test cross-tenant read, write, export, search, cache and object-storage paths with at least two tenants before hosted release.

### Auditability

- Append audit records for scope creation, approval, policy denial, tool execution, artifact access, remediation, promotion and deletion.
- Include actor, tenant, action, resource, decision, policy version, time, correlation ID and redacted result metadata.
- Prevent ordinary application roles from modifying or deleting audit history.
- Never log passwords, raw tokens, private keys, authorization headers, or full secret-bearing source lines.

## Fail-safe behavior

If policy evaluation fails, identity is unavailable, tenant context is missing, scope is expired, the worker escapes its resource budget, an artifact fails validation, or audit logging is unavailable, the operation stops. No fail-open fallback is permitted for privileged actions.

## Secure deployment boundary

The current v1.0.1 API and dashboard are development prototypes, not a hardened hosted architecture. Do not expose them to the public internet. Production requires independently reviewed authentication, authorization, tenant isolation, rate limits, CSRF/CORS policy, secure cookie settings, deployment secrets, backups, monitoring, incident response, recovery tests, and security assessment.


## Cloudflare engine boundary (2.0.0)

Sentinel vendors Cloudflare's `skills/security-audit/` folder verbatim at the pinned commit recorded in `third_party/cloudflare-security-audit/VENDOR.md`. Cloudflare phase prompts, attack-class playbooks, report schema and CommonJS validators are upstream material. Sentinel adapts them through `adapters/`, `sentinel_core/cloudflare_validation.py`, and the scope-gated `sentinel_core/engine.py`.

Sentinel-native controls remain authoritative: scope validation precedes every phase; secret redaction and prompt-injection defenses apply before model context; target execution requires OS-enforced isolation; the fresh Cloudflare verifier is the one Independent Validator; and remediation requires human approval tied to an exact diff hash. The exact command is documented in `integrations/cloudflare-security-audit/README.md`.
