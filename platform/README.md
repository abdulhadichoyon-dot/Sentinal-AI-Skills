# Sentinel AI Platform (v1.0.1 package / demo prototype)

This release includes a local-only FastAPI control-plane demo and a Next.js dashboard shell. The API stores demo state in process memory and deliberately does not execute scans. The local offline source-review CLI lives in the root `sentinel_core` package and is not wired to the platform worker.

**Do not expose this platform to the public internet.** It has no production authentication, persistent multi-tenant control plane, verified tenant isolation, connected worker or production artifact pipeline.

## Backend demo

```bash
cd platform/backend
python -m venv .venv
# activate the environment
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open `http://127.0.0.1:8000/docs`. Demo mutation requests require `X-Sentinel-Demo-Ack: local-development-only`. No target execution is possible through this API.

Run the complete suite with `python -m pip install -e ".[test]"` from the package root, then `python -m pytest -q`.

## Frontend shell

```bash
cd platform/frontend
npm install
npm run dev
```

The dashboard is static UI and does not yet authenticate or call the API. A production frontend build has not been verified in this package environment.

## Before deployment

Complete `docs/RELEASE-GATES.md`, including real identity verification, server-side authorization, tenant isolation tests, persistent state, rate limiting, CSRF/CORS controls, reviewed migrations, isolated worker, artifact signing/promotion, audit integrity, retention/deletion, backups and independent security review.
