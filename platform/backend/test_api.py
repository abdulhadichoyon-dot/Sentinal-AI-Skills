from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from app.main import app, SCOPES, RUNS

client = TestClient(app)
ACK = {'X-Sentinel-Demo-Ack': 'local-development-only'}

def setup_function():
    SCOPES.clear(); RUNS.clear()

def test_health_discloses_execution_disabled():
    r = client.get('/health')
    assert r.status_code == 200 and r.json()['execution'] == 'disabled'

def test_scope_locked_without_demo_ack():
    body = {'asset_id':'local-repo','owner':'demo','authorizer':'demo-user','methods':['source_review'],'valid_from':datetime.now(timezone.utc).isoformat(),'valid_until':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),'evidence_ref':'local-approval','in_scope_paths':['.']}
    assert client.post('/v1/scopes', json=body).status_code == 403

def test_scope_and_run_flow_is_local_and_queued():
    body = {'asset_id':'local-repo','owner':'demo','authorizer':'demo-user','methods':['source_review'],'valid_from':datetime.now(timezone.utc).isoformat(),'valid_until':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),'evidence_ref':'local-approval','in_scope_paths':['.']}
    scope = client.post('/v1/scopes', json=body, headers=ACK)
    assert scope.status_code == 201
    run = client.post('/v1/runs', json={'scope_id':scope.json()['id'],'source_ref':'abc123','profile':'quick','domains':['web-application']}, headers=ACK)
    assert run.status_code == 202
    assert run.json()['status'] == 'queued'
    assert run.json()['execution'] == 'not_configured'

def test_unknown_domain_rejected():
    body = {'asset_id':'local-repo','owner':'demo','authorizer':'demo-user','methods':['source_review'],'valid_from':datetime.now(timezone.utc).isoformat(),'valid_until':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),'evidence_ref':'local-approval','in_scope_paths':['.']}
    scope = client.post('/v1/scopes', json=body, headers=ACK).json()
    r = client.post('/v1/runs', json={'scope_id':scope['id'],'source_ref':'abc','domains':['unknown']}, headers=ACK)
    assert r.status_code == 422

def test_future_start_scope_rejected():
    body = {'asset_id':'local-repo','owner':'demo','authorizer':'demo-user','methods':['source_review'],'valid_from':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),'valid_until':(datetime.now(timezone.utc)+timedelta(days=2)).isoformat(),'evidence_ref':'local-approval','in_scope_paths':['.']}
    r = client.post('/v1/scopes', json=body, headers=ACK)
    assert r.status_code == 422


def test_naive_scope_timestamps_rejected():
    body = {'asset_id':'local-repo','owner':'demo','authorizer':'demo-user','methods':['source_review'],'valid_from':'2026-12-04T00:00:00','valid_until':'2026-12-05T00:00:00','evidence_ref':'local-approval','in_scope_paths':['.']}
    r = client.post('/v1/scopes', json=body, headers=ACK)
    assert r.status_code == 422


def test_scope_rejects_parent_traversal_path():
    body = {'asset_id':'local-repo','owner':'demo','authorizer':'demo-user','methods':['source_review'],'valid_from':datetime.now(timezone.utc).isoformat(),'valid_until':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),'evidence_ref':'local-approval','in_scope_paths':['../other-repo']}
    assert client.post('/v1/scopes', json=body, headers=ACK).status_code == 422


def test_run_requires_review_method_scope():
    body = {'asset_id':'local-repo','owner':'demo','authorizer':'demo-user','methods':['owner_report_import'],'valid_from':datetime.now(timezone.utc).isoformat(),'valid_until':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),'evidence_ref':'local-approval','in_scope_paths':['.']}
    scope = client.post('/v1/scopes', json=body, headers=ACK)
    assert scope.status_code == 201
    run = client.post('/v1/runs', json={'scope_id':scope.json()['id'],'source_ref':'abc123','profile':'quick','domains':['web-application']}, headers=ACK)
    assert run.status_code == 403


def test_run_rejects_empty_domain_list():
    body = {'asset_id':'local-repo','owner':'demo','authorizer':'demo-user','methods':['source_review'],'valid_from':datetime.now(timezone.utc).isoformat(),'valid_until':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),'evidence_ref':'local-approval','in_scope_paths':['.']}
    scope = client.post('/v1/scopes', json=body, headers=ACK)
    assert scope.status_code == 201
    run = client.post('/v1/runs', json={'scope_id':scope.json()['id'],'source_ref':'abc123','profile':'quick','domains':[]}, headers=ACK)
    assert run.status_code == 422
