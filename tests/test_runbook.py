from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import pytest
from sentinel_core.authorization import load_scope
from sentinel_core.runbook import run_local_assessment


def make_scope(tmp_path: Path):
    root = tmp_path / "asset"
    root.mkdir()
    (root / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
    now = datetime.now(timezone.utc)
    scope_data = {"scope_id": "scope-run", "asset_id": "asset-run", "owner": "owner",
                  "authorizer": "owner", "methods": ["source_review"],
                  "valid_from": (now-timedelta(minutes=1)).isoformat(),
                  "valid_until": (now+timedelta(minutes=10)).isoformat(),
                  "evidence_ref": "approval-42", "asset_root": str(root),
                  "in_scope_paths": ["."], "exclusions": []}
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps(scope_data), encoding="utf-8")
    return root, load_scope(scope_file)


def test_local_assessment_returns_deferred_coverage_and_candidates(tmp_path):
    root, scope = make_scope(tmp_path)
    result = run_local_assessment(root, scope, "commit:abc")
    assert result["authorization"]["decision"]["decision"] == "allow"
    assert result["local_review"]["summary"]["candidate_count"] == 1
    assert all(row["state"] == "deferred" for row in result["coverage_ledger"]["units"])
    assert "No scanner binaries" in " ".join(result["limitations"])


def test_local_assessment_requires_exact_authorized_root(tmp_path):
    root, scope = make_scope(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(PermissionError):
        run_local_assessment(other, scope, "commit:abc")
