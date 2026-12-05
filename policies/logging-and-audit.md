# Logging and audit policy

Log actor, tenant, run id, event, object id, decision, timestamp, policy version, tool/version and outcome. Never log secrets, auth tokens, full sensitive payloads or unrestricted environment variables. Protect audit logs from ordinary tenant mutation; consider append-only storage and integrity checks. Set alerting for scope changes, approval changes, access denials, worker escape signals, data exports and unusual volume.
