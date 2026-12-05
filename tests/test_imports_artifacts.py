import json
from pathlib import Path
import pytest
from sentinel_core.imports import import_json_report
from sentinel_core.artifacts import create_receipt, verify_receipt, sha256_file


def test_gitleaks_import_never_persists_secret_value(tmp_path: Path):
    report = tmp_path / "gitleaks.json"
    report.write_text(json.dumps([{"RuleID":"generic-api-key", "File":"app.py", "StartLine":7, "Secret":"super-secret-value", "Match":"super-secret-value"}]))
    findings = import_json_report(report, "gitleaks", "demo-app", "abc123")
    assert len(findings) == 1
    serialized = json.dumps(findings)
    assert "super-secret-value" not in serialized
    assert findings[0]["status"] == "candidate"
    assert findings[0]["confidence"] == "low"


def test_unknown_tool_is_rejected(tmp_path: Path):
    report = tmp_path / "empty.json"
    report.write_text("{}")
    with pytest.raises(ValueError):
        import_json_report(report, "unknown", "asset", "ref")


def test_import_rejects_symlink(tmp_path: Path):
    source = tmp_path / "report.json"
    source.write_text("{}")
    link = tmp_path / "link.json"
    link.symlink_to(source)
    with pytest.raises(ValueError):
        import_json_report(link, "semgrep", "asset", "ref")


def test_receipt_detects_tampering(tmp_path: Path):
    artifact = tmp_path / "report.json"
    artifact.write_text('{"ok":true}')
    receipt = create_receipt(artifact, "security-report", "commit-123")
    assert verify_receipt(artifact, receipt)
    artifact.write_text('{"ok":false}')
    assert not verify_receipt(artifact, receipt)
    assert receipt["signature_status"] == "unsigned"


def test_receipt_rejects_oversized_artifact(tmp_path: Path):
    artifact = tmp_path / "large.bin"
    artifact.write_bytes(b"x" * 32)
    with pytest.raises(ValueError):
        sha256_file(artifact, max_bytes=16)
