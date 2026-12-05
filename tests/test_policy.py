from datetime import datetime, timedelta, timezone
from sentinel_core.policy import evaluate_action


def scope():
    now = datetime.now(timezone.utc)
    return {"scope_id": "scope-1", "asset_id": "asset-1", "evidence_ref": "owner-ticket-123",
            "methods": ["source_review", "static_analysis"],
            "valid_from": (now - timedelta(minutes=2)).isoformat(),
            "valid_until": (now + timedelta(minutes=20)).isoformat()}


def test_low_risk_action_requires_explicit_scope_method():
    assert evaluate_action(scope(), "source_read").decision == "allow"
    assert evaluate_action(scope(), "local_fixture_tests").decision == "deny"


def test_unknown_and_prohibited_actions_fail_closed():
    assert evaluate_action(scope(), "run_shell").decision == "deny"
    assert evaluate_action(scope(), "stealth").decision == "deny"


def test_high_impact_actions_never_self_certify_local_approval():
    s = scope()
    for action in ("patch_proposal", "apply_patch", "dependency_upgrade", "database_migration", "deploy", "secret_rotation"):
        decision = evaluate_action(s, action)
        assert decision.decision == "approval_required"
        assert decision.required_approval == "trusted_external_approval_verification"
        assert "cannot verify approvals" in decision.reason


def test_caller_supplied_signature_verified_flag_is_not_an_api():
    s = scope()
    # The local policy function intentionally accepts no approval dictionary.
    # A caller must not be able to turn an untrusted JSON boolean into approval.
    import pytest
    with pytest.raises(TypeError):
        evaluate_action(s, "apply_patch", approval={"signature_verified": True})


def test_expired_scope_denies_action():
    s = scope()
    s["valid_until"] = (datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat()
    assert evaluate_action(s, "source_read").decision == "deny"
