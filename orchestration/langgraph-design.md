# LangGraph orchestration design

This is a graph specification; it does not instantiate a live graph in v1.0.1.

## State

`run_id`, `tenant_id`, `authorization_scope`, `target_ref`, `profile`, `coverage_ledger`, `candidate_findings`, `validated_findings`, `approvals`, `remediation_plans`, `verification_results`, `tool_provenance`, `budget`, `policy_version`, `run_status`.

## Nodes

1. `validate_authorization`
2. `initialize_metadata`
3. `reconnaissance`
4. `plan_coverage`
5. `run_scanner_tasks`
6. `run_auditor_tasks`
7. `run_infrastructure_tasks`
8. `normalize_candidates`
9. `coverage_critic`
10. `independent_validation`
11. `risk_prioritization`
12. `human_approval_gate`
13. `prepare_remediation`
14. `verify_patch`
15. `guardian_schedule_registration`
16. `generate_report`
17. `close_run`

## Edges and gates

Authorization failure → `blocked` and report. Reconnaissance → coverage plan. Each scan/hunt task returns to parent state through schema validation. Coverage critic may add missing planned units only within existing scope. Candidate validation routes confirmed, rejected or needs_validation. Only confirmed findings can enter remediation planning. Approval gate binds to exact diff digest. Patch verification must use an independent validator. Guardian is a separate owner-authorized workflow, not an automatic continuation that expands scope.

## Execution model

Use persistent checkpoints with tenant/run isolation. Every agent node has explicit read/write capabilities and deadline. Tool calls go through allowlisted adapters. Target-controlled process work runs in external isolated workers, never inside the graph process. Model retries are bounded. All transitions emit redacted audit events.
