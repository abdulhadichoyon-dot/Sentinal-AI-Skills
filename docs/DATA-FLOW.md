# Data flow and retention

> **Implementation status:** This document describes the target production architecture. It is not a claim that v1.0.1 implements these platform controls. The shipped FastAPI service is a local demo with in-memory state; production identity, tenant isolation, worker execution, storage lifecycle enforcement and telemetry pipelines are not implemented. See `docs/IMPLEMENTATION-STATUS.md`.

# Data flow and retention

1. User submits target metadata and authorization proof.
2. API validates user, tenant membership, scope, method allowlist and time window.
3. API stores run metadata without secrets and creates immutable job configuration.
4. Worker receives source snapshot and approved tool inputs in isolated scratch storage.
5. Tool output is size-limited, parsed, normalized and redacted by trusted code.
6. Agents see only the minimum context required for their assignment.
7. Parent reconciles structured candidate records; independent validator checks candidates.
8. Approvals and patch hashes are stored with actor/time/reason.
9. Reports and evidence references are retained according to tenant policy.
10. Expired job scratch, temporary source snapshots and deleted tenant artifacts are purged and purge events recorded.

Never store plaintext secrets in findings or telemetry. Do not persist raw production data. Keep source snapshots private, access-controlled and short-lived. Retention defaults should be configured by deployment owner, not silently hard-coded by an agent. Deletion must include object storage, derived artifacts, caches and backups according to the documented retention schedule.
