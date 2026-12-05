# Sentinel AI architecture

## Architectural principles

1. **Policy before capability:** no tool or agent can expand its own scope.
2. **Evidence before assertions:** structured source locations and validated observations are required.
3. **Separation of duties:** hunting, remediation and final validation are different roles.
4. **Least privilege:** ephemeral credentials, scoped integrations and tenant boundaries.
5. **Deterministic core:** schema validation, fingerprinting, redaction and policy checks are normal code, not LLM guesses.
6. **Modular intelligence:** standards, tool adapters and domain playbooks are versioned independently.
7. **Honest coverage:** tested, partial, blocked, unsupported and not-applicable states remain visible.

## Logical components

### Skill runtime

Loads `SKILL.md`, selected domain playbooks, policies and schemas. It adapts to the host agent's task/delegation mechanism without assuming a specific vendor API.

### Policy gate

Validates authorization scope, permitted methods, time window, data policy, sandbox capability and approval requirement before tool actions.

### Parent orchestrator

Coordinates phases, run metadata, budgets, agent assignment, state transitions and artifact ownership. A state-machine/graph implementation is specified in `orchestration/langgraph-design.md`.

### Specialist agents

Scanner, Auditor, Infrastructure, Remediator, Validator and Guardian. Agent outputs are untrusted candidate data until parsed and checked.

### Security Intelligence Core

Contains source registry, versioned control mappings, domain taxonomies, cryptography guidance, tool registry and remediation patterns. The knowledge ingestion pipeline is manual/review-gated in this foundation.

### Evidence and report service

Stores findings, evidence references, coverage units, approvals, remediation plans and reports. Secrets and unnecessary personal data are excluded.

### Tool adapter layer

Normalizes outputs from selected tools. Adapter contracts are documented; actual binaries/credentials are not included.

### Platform

Next.js client, FastAPI control plane, Supabase persistence/authentication, background workers and isolated job runners. Workers are untrusted execution zones and must not share host credentials or sockets.

## Trust boundaries

- Browser/client ↔ API
- Tenant ↔ tenant
- API/control plane ↔ worker
- Worker ↔ target source snapshot
- Agent ↔ untrusted repository content
- External tool ↔ normalized adapter result
- Approval authority ↔ proposed change
- Knowledge source ↔ reviewed knowledge catalog

## Data flow

Authorization scope is checked before a run is created. A repository snapshot and tool reports are treated as untrusted inputs. Static evidence is normalized. The parent creates coverage tasks. Agents return candidate artifacts under isolated write roots. A different validator checks each candidate. Confirmed findings enter prioritization; remediator writes only a patch proposal. The owner approves a diff-bound change. Verification runs in a disposable sandbox. The report is generated from schema-valid records and retains explicit coverage gaps.

## Deployment boundaries

Never run target-controlled code inside the web API process. The API schedules a worker job with an immutable scope and source snapshot. Worker receives only a per-run token with minimal access; network egress is denied. Job outputs are size-limited and parsed by trusted code after worker termination. Production deployment requires a separate threat model, penetration test by authorized professionals, secrets review, RLS test suite, backup/restore exercise and incident response plan.
