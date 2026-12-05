# Installation and use

## Agent skill

`SKILL.md` is the entrypoint. Keep the complete Sentinel directory available to the coding agent because the entrypoint references the `agents/`, `domains/`, `policies/`, `workflows/`, `schemas/`, `knowledge/` and `docs/` directories.

For Antigravity or another coding-agent host, open the Sentinel directory as part of the authorized project workspace and instruct the agent to load `SKILL.md` before performing security work. If the host supports a native skills directory, place the full Sentinel folder there and preserve its internal relative paths. This package has not yet passed a host-specific Antigravity installation/conformance test, so confirm that the agent can read the referenced files before relying on it.

Do not copy only `SKILL.md` into a host that cannot access the accompanying directories. In that case the agent receives the operating contract but not the full playbooks, policies or schemas.

## Python local review utilities

Requires Python 3.10 or newer:

```bash
python -m pip install -e ".[test]"
python -m sentinel_core validate-package .
python -m pytest -q
```

For the complete authorized local review workflow, follow `LOCAL-AUDIT-RUNBOOK.md`.

## Platform prototype

The FastAPI control-plane demo and Next.js dashboard shell are optional. They are local development artifacts only. See `../platform/README.md`. Do not expose the API or dashboard to a public network.

## Release builder

After modifying source files, run this from the package root:

```bash
python scripts/build_release.py --output-dir /path/outside/the/package
```

The builder regenerates the SHA-256 package manifest, runs the package validator, creates a ZIP archive and writes a SHA-256 sidecar. It refuses an output directory inside the package tree. The manifest is an integrity inventory, not a digital signature or proof of publisher identity.


## Local core utilities

Install the package in a virtual environment, then use:

```bash
python -m sentinel_core doctor
python -m sentinel_core validate-package /path/to/Sentinel-AI-Universal
python -m sentinel_core validate-scope /absolute/path/to/scope.json
python -m sentinel_core policy-check /absolute/path/to/scope.json source_read
```

`doctor` only checks executable presence. It does not execute or update tools. `policy-check` is a local decision helper, not identity proof or a cryptographic approval service. It always blocks high-impact actions pending trusted external verification; no JSON flag can self-approve a change.


The CLI creates report/output files exclusively and refuses to overwrite an existing file or final-component symlink. Choose a fresh output filename or move the previous report aside before running again.
