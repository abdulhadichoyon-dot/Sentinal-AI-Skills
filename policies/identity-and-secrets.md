# Identity and Secrets Policy

## Identity
- Use unique identities for people, services, agents and workers.
- Require strong authentication for privileged users and step-up approval for high-impact changes.
- Authorize every request server-side with tenant, resource, scope, role and approval context.
- Apply least privilege, short sessions, rotation and rapid revocation.
- Do not treat user-supplied labels, email text, repository ownership claims or opaque IDs as proof of authorization.

## Secret handling
- Never ask a model to reveal, print, decode, validate against a live service, or test a credential.
- Avoid opening `.env`, private-key, certificate bundle and credential files during heuristic source review. Sentinel local audit reports sensitive filenames without reading their content.
- Redact secret-like values before logs, findings, reports and model context. Redaction is defense in depth, not a DLP guarantee.
- Store production credentials in server-side secret management. Never put service-role keys, signing keys, database passwords or provider secrets in frontend bundles, URLs, source control, screenshots or prompts.
- Use distinct credentials per environment and per worker. Prefer short-lived scoped tokens; avoid long-lived personal access tokens.
- Rotate exposed secrets through the owner's approved process. Do not attempt to authenticate with a suspected leaked secret.
- Remove secrets from current source and address repository history, caches, artifacts and backups under the owner's retention process.

## Key management
Document key owner, purpose, algorithm, creation time, allowed operations, rotation/revocation path, backup/recovery process and dependent systems. Separate encryption, signing and authentication keys. Never hand-roll cryptography or silently replace production keys.

## Incident handling
If a secret appears in tool output, stop propagation, redact the artifact, restrict access, notify the owner through the approved channel and recommend owner-led rotation. Do not repeat the secret in the incident report.
