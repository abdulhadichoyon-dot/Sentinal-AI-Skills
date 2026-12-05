# Workflow: Intake and Scope

1. Identify asset owner, named authorizer, asset ID, and exact source/environment.
2. Collect written approval reference, validity window with timezone, allowed methods, in-scope paths, exclusions, data constraints, report audience and emergency stop contact.
3. Validate that the scope is current, unambiguous and deny-by-default. A scope JSON is an owner attestation, not proof of identity.
4. Classify whether the task is guidance, local source review, imported report review, local fixture testing, or monitoring.
5. Refuse or narrow unauthorized live targets and high-impact actions.
6. Create run metadata and record assumptions before inspection.
7. Stop if ownership, scope, method or authorization evidence is missing.

Output: scope record, allowed method list, exclusions, run ID and explicit stop conditions.


## Cloudflare gate
A `run full audit` request dispatches only to the vendored engine after `validate-scope` passes.
