# Sentinel Security Domains

The skill maintains one playbook for each domain. A run should select domains from an owner-approved asset inventory and architecture map. Domain relevance is not inferred from a technology name alone.

Each domain ledger entry must retain: component, trust boundary, control objective, evidence method, source ref, owner, state, exclusions and reason. All 20 domains remain visible in the report. A domain may be `not_applicable` only with an owner-reviewed reason; otherwise it remains `deferred`, `blocked`, or `out_of_scope`.

The playbooks are defensive review guides. They are not test scripts for public targets and do not authorize probing, exploitation, or operational changes.
