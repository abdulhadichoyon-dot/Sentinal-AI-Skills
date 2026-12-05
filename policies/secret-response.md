# Secret exposure response

Never reproduce secret values in outputs. Identify only type, location, last safe characters if explicitly allowed (default: none), and exposure context. Recommend owner-managed revocation/rotation through the provider's official console or secret manager; check dependent consumers and audit logs through approved procedures. Do not test whether a credential works, use it, or attempt access. Avoid committing replacement secret values into source.
