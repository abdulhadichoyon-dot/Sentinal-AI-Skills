# Workflow: Independent Verification

Assign a reviewer who did not originate the candidate or author the patch. The reviewer re-reads exact source refs and evidence, identifies the decisive security property, uses deterministic local fixtures/tests where appropriate, checks for counter-evidence, and records method/version/results/limitations.

Never reproduce against production or an unrelated third party. If decisive evidence is unavailable, retain `needs_validation`. For fixes, verify the exact patch digest and resulting source ref; only then mark `verified_fixed`.


## Cloudflare compatibility
Cloudflare's fresh verifier is unified with Sentinel's Independent Validator. There is exactly one independent validation path.
