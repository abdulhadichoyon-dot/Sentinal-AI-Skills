import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinel_core.authorization import load_scope, is_path_authorized
from sentinel_core.local_audit import audit_local
from sentinel_core.validate import validate_findings


class AuthorizationAndAuditTests(unittest.TestCase):
    def _scope(self, root: Path):
        now = datetime.now(timezone.utc)
        return {
            "scope_id": "scope-test-01",
            "asset_id": "owned-test-project",
            "owner": "test-owner",
            "authorizer": "test-authorizer",
            "methods": ["source_review", "static_analysis"],
            "asset_root": str(root),
            "in_scope_paths": ["."],
            "exclusions": ["excluded"],
            "valid_from": (now - timedelta(minutes=2)).isoformat(),
            "valid_until": (now + timedelta(minutes=30)).isoformat(),
            "evidence_ref": "approval-record-2026-001",
        }

    def _write_scope(self, root: Path, scope: dict) -> Path:
        path = root / "scope.json"
        path.write_text(json.dumps(scope), encoding="utf-8")
        return path

    def test_local_audit_is_read_only_and_redacts_secret_values(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text(
                "API_KEY = 'supersecretvalue123'\nrequests.get(url, verify=False)\n",
                encoding="utf-8",
            )
            (root / ".env").write_text("SECRET_TOKEN=do-not-read-this-value\n", encoding="utf-8")
            (root / "excluded").mkdir()
            (root / "excluded" / "bad.py").write_text("debug=True\n", encoding="utf-8")

            scope = load_scope(self._write_scope(root, self._scope(root)))
            result = audit_local(root, scope, "commit:0123456789abcdef")
            serialized = json.dumps(result)

            self.assertNotIn("supersecretvalue123", serialized)
            self.assertNotIn("do-not-read-this-value", serialized)
            self.assertNotIn("excluded/bad.py", serialized)
            self.assertEqual(result["summary"]["sensitive_files_not_opened"], 1)
            self.assertGreaterEqual(result["summary"]["candidate_count"], 2)
            self.assertTrue(all(f["status"] == "candidate" for f in result["findings"]))
            self.assertTrue(all("severity" not in f for f in result["findings"]))
            self.assertEqual(validate_findings(result["findings"]), [])
            self.assertTrue(all(u["state"] == "deferred" for u in result["coverage_ledger"]["units"]))

    def test_local_audit_maps_candidates_to_relevant_domains(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "service.py").write_text(
                "requests.get(url, verify=False)\nsubprocess.run(cmd, shell=True)\n",
                encoding="utf-8",
            )
            scope = load_scope(self._write_scope(root, self._scope(root)))
            result = audit_local(root, scope, "commit:domain-test")
            domains = {item["domain"] for item in result["findings"]}
            self.assertIn("cryptography-key-management", domains)
            self.assertIn("web-application", domains)

    def test_local_audit_skips_symlinked_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "project"
            root.mkdir()
            outside = Path(temp) / "outside.py"
            outside.write_text("debug=True\n", encoding="utf-8")
            (root / "linked.py").symlink_to(outside)
            scope = load_scope(self._write_scope(root, self._scope(root)))
            result = audit_local(root, scope, "commit:symlink-test")
            self.assertEqual(result["summary"]["files_reviewed"], 0)
            self.assertEqual(result["summary"]["candidate_count"], 0)

    def test_scope_rejects_placeholder_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = self._scope(root)
            scope["evidence_ref"] = "REPLACE_WITH_REAL_OWNER_APPROVAL_REFERENCE"
            scope_file = self._write_scope(root, scope)
            with self.assertRaisesRegex(ValueError, "actual authorization"):
                load_scope(scope_file)

    def test_windows_drive_relative_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = self._scope(root)
            scope["in_scope_paths"] = ["C:relative\\path"]
            with self.assertRaisesRegex(ValueError, "safe relative paths"):
                load_scope(self._write_scope(root, scope))

    def test_scope_path_containment_and_exclusion(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "src").mkdir()
            (root / "excluded").mkdir()
            scope = load_scope(self._write_scope(root, self._scope(root)))
            self.assertTrue(is_path_authorized(scope, root / "src"))
            self.assertFalse(is_path_authorized(scope, root / "excluded"))
            self.assertFalse(is_path_authorized(scope, root.parent))

    def test_confirmed_finding_requires_independent_validation(self):
        record = {
            "id": "f-1", "fingerprint": "a" * 64, "title": "Confirmed issue",
            "status": "confirmed", "severity": "high", "confidence": "high",
            "asset_id": "asset", "source_ref": "commit:abc", "created_at": datetime.now(timezone.utc).isoformat(),
            "evidence": [{"kind": "source", "description": "Reproducible evidence", "source_ref": "commit:abc", "redacted": True}],
        }
        self.assertTrue(any("independent validator" in error for error in validate_findings([record])))
        record["validator"] = {"independent": True, "validator_id": "reviewer-2"}
        self.assertEqual(validate_findings([record]), [])

    def test_scope_expiration_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scope = self._scope(root)
            now = datetime.now(timezone.utc)
            scope["valid_from"] = (now - timedelta(days=2)).isoformat()
            scope["valid_until"] = (now - timedelta(days=1)).isoformat()
            with self.assertRaisesRegex(ValueError, "not currently valid"):
                load_scope(self._write_scope(root, scope))


if __name__ == "__main__":
    unittest.main()
