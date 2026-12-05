"""Sentinel AI control-plane API prototype. No target scanning is executed here."""
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from pathlib import PurePosixPath, PureWindowsPath
from uuid import UUID, uuid4
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, field_validator

app = FastAPI(title="Sentinel AI Control Plane", version="1.0.1-skill-release-demo", description="Defensive assessment orchestration API. Workers are isolated and separately deployed.")

class Profile(str, Enum):
    quick = "quick"
    standard = "standard"
    deep = "deep"

ScopeMethod = Literal[
    "source_review", "static_analysis", "local_fixture_tests",
    "owner_report_import", "passive_telemetry_review",
]
ALLOWED_DOMAINS = {
    "web-application", "api", "mobile", "desktop-software", "database-storage",
    "cloud", "network", "containers-orchestration", "os-server", "ai-llm", "iot",
    "ot-industrial", "cryptography-key-management", "identity-access-management",
    "software-supply-chain", "security-operations", "data-privacy",
    "governance-risk-compliance", "business-continuity-resilience", "physical-environmental",
}

class ScopeIn(BaseModel):
    asset_id: str = Field(min_length=1, max_length=255)
    owner: str = Field(min_length=1, max_length=255)
    authorizer: str = Field(min_length=1, max_length=255)
    methods: list[ScopeMethod] = Field(min_length=1, max_length=5)
    in_scope_paths: list[str] = Field(min_length=1, max_length=100)
    exclusions: list[str] = Field(default_factory=list, max_length=100)
    valid_from: datetime
    valid_until: datetime
    evidence_ref: str = Field(min_length=1, max_length=2048)

    @field_validator("in_scope_paths", "exclusions")
    @classmethod
    def validate_relative_paths(cls, values: list[str]) -> list[str]:
        for raw in values:
            if not raw or not raw.strip() or "\x00" in raw:
                raise ValueError("Scope paths must be non-empty relative paths")
            posix = PurePosixPath(raw.replace("\\", "/"))
            windows = PureWindowsPath(raw)
            if posix.is_absolute() or windows.is_absolute() or windows.drive or ".." in posix.parts or ".." in windows.parts:
                raise ValueError("Scope paths must not be absolute or contain parent traversal")
        return values

class RunIn(BaseModel):
    scope_id: UUID
    source_ref: str = Field(min_length=1, max_length=255)
    profile: Profile = Profile.standard
    domains: list[str] = Field(min_length=1, max_length=20)

# In-memory stores are deliberately for local demonstration only. Production must use Supabase RLS.
SCOPES: dict[str, dict[str, Any]] = {}
RUNS: dict[str, dict[str, Any]] = {}

@app.get('/health')
def health():
    return {"status": "ok", "service": "sentinel-control-plane", "version": "1.0.1-skill-release-demo", "execution": "disabled"}

@app.post('/v1/scopes', status_code=201)
def create_scope(body: ScopeIn, x_sentinel_demo_ack: str | None = Header(default=None)):
    if x_sentinel_demo_ack != 'local-development-only':
        raise HTTPException(403, 'Demo API is locked. Set X-Sentinel-Demo-Ack: local-development-only for local-only use; never expose this prototype publicly.')
    now = datetime.now(timezone.utc)
    if body.valid_from.tzinfo is None or body.valid_until.tzinfo is None:
        raise HTTPException(422, 'Authorization timestamps must include explicit timezone information.')
    start = body.valid_from.astimezone(timezone.utc)
    end = body.valid_until.astimezone(timezone.utc)
    if end <= start or start > now or end <= now:
        raise HTTPException(422, 'Authorization scope must be active now and have a future expiry.')
    if len(set(body.methods)) != len(body.methods):
        raise HTTPException(422, 'Duplicate authorization methods are not allowed.')
    sid = str(uuid4())
    SCOPES[sid] = {**body.model_dump(mode='json'), 'id': sid, 'status': 'active'}
    return SCOPES[sid]

@app.post('/v1/runs', status_code=202)
def create_run(body: RunIn, x_sentinel_demo_ack: str | None = Header(default=None)):
    if x_sentinel_demo_ack != 'local-development-only':
        raise HTTPException(403, 'Local demo acknowledgement required.')
    scope = SCOPES.get(str(body.scope_id))
    if not scope:
        raise HTTPException(404, 'Authorization scope not found.')
    if not set(scope['methods']).intersection({'source_review', 'static_analysis'}):
        raise HTTPException(403, 'Scope does not authorize source review or static analysis.')
    start = datetime.fromisoformat(scope['valid_from'].replace('Z', '+00:00'))
    expiry = datetime.fromisoformat(scope['valid_until'].replace('Z', '+00:00'))
    now = datetime.now(timezone.utc)
    if start > now or expiry <= now or scope['status'] != 'active':
        raise HTTPException(409, 'Authorization scope is not currently active.')
    if len(set(body.domains)) != len(body.domains) or not set(body.domains).issubset(ALLOWED_DOMAINS):
        raise HTTPException(422, 'Unknown or duplicate security domain.')
    rid = str(uuid4())
    RUNS[rid] = {'id': rid, 'scope_id': str(body.scope_id), 'source_ref': body.source_ref, 'profile': body.profile.value, 'domains': body.domains, 'status': 'queued', 'execution': 'not_configured', 'created_at': datetime.now(timezone.utc).isoformat()}
    return RUNS[rid]

@app.get('/v1/runs')
def list_runs(x_sentinel_demo_ack: str | None = Header(default=None)):
    if x_sentinel_demo_ack != 'local-development-only':
        raise HTTPException(403, 'Local demo acknowledgement required.')
    return {'items': list(RUNS.values()), 'count': len(RUNS)}

@app.get('/v1/runs/{run_id}')
def get_run(run_id: UUID, x_sentinel_demo_ack: str | None = Header(default=None)):
    if x_sentinel_demo_ack != 'local-development-only':
        raise HTTPException(403, 'Local demo acknowledgement required.')
    run = RUNS.get(str(run_id))
    if not run:
        raise HTTPException(404, 'Run not found.')
    return run
