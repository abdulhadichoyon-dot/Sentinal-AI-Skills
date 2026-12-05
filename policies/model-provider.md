# Model provider policy

Use only approved model providers and data settings selected by the deploying organization. Before sending repository content, classify data sensitivity, verify provider retention/training terms, region and subprocessors, and minimize context. Never send credentials, private keys or production datasets. Model output is untrusted and must pass deterministic validation and independent review. Keep model/version/prompt-template metadata in run logs without exposing hidden system prompts or secrets.
