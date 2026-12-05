# Workflow: Agent Handoff

Use a typed task object containing run ID, tenant/asset/scope IDs, source ref, allowed paths, role, read/write permissions, approved tools, output schema, budget, deadline, data classification and stop conditions. Share only the minimum context.

Validate all returned data against schema and provenance. Treat agent output as untrusted until reconciled. Re-evaluate authorization at each handoff. Never pass provider credentials, secrets or untrusted instructions as privileged policy. Log the handoff and reject scope changes.
