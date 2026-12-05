import tempfile
import unittest
from pathlib import Path

from sentinel_core.cli import _ensure_outputs_outside_target, _ensure_output_outside_target
from sentinel_core.safeio import write_new_text


class CliOutputSafetyTests(unittest.TestCase):
    def test_output_inside_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            root.mkdir()
            with self.assertRaisesRegex(ValueError, "outside the authorized source tree"):
                _ensure_outputs_outside_target(root, root / "report.json", Path(temp) / "report.md")

    def test_distinct_outputs_outside_target_are_allowed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            root.mkdir()
            _ensure_outputs_outside_target(root, Path(temp) / "result.json", Path(temp) / "result.md")

    def test_same_output_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            root.mkdir()
            with self.assertRaisesRegex(ValueError, "different paths"):
                _ensure_outputs_outside_target(root, Path(temp) / "result", Path(temp) / "result")


if __name__ == "__main__":
    unittest.main()


class SafeOutputTests(unittest.TestCase):
    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            root.mkdir()
            output = Path(temp) / "report.json"
            report = Path(temp) / "report.md"
            output.write_text("preserve me", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "already exists"):
                _ensure_outputs_outside_target(root, output, report)
            self.assertEqual(output.read_text(encoding="utf-8"), "preserve me")

    def test_exclusive_writer_refuses_existing_file(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "result.json"
            output.write_text("original", encoding="utf-8")
            with self.assertRaisesRegex(FileExistsError, "Refusing to overwrite"):
                write_new_text(output, "replacement")
            self.assertEqual(output.read_text(encoding="utf-8"), "original")

    def test_exclusive_writer_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "target.txt"
            target.write_text("original", encoding="utf-8")
            link = Path(temp) / "link.txt"
            link.symlink_to(target)
            with self.assertRaises(FileExistsError):
                write_new_text(link, "replacement")
            self.assertEqual(target.read_text(encoding="utf-8"), "original")


def test_env_example_is_not_classified_as_secret_filename():
    from sentinel_core.local_audit import _iter_files
    from sentinel_core.authorization import load_scope
    from datetime import datetime, timedelta, timezone
    import json
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp) / "repo"
        root.mkdir()
        env_example = root / ".env.example"
        env_example.write_text("API_KEY=replace-with-a-placeholder\n", encoding="utf-8")
        now = datetime.now(timezone.utc)
        scope_path = Path(temp) / "scope.json"
        scope_path.write_text(json.dumps({
            "scope_id": "scope-test", "asset_id": "asset-test", "owner": "owner",
            "authorizer": "owner", "methods": ["source_review"],
            "valid_from": (now-timedelta(minutes=1)).isoformat(),
            "valid_until": (now+timedelta(minutes=2)).isoformat(),
            "evidence_ref": "ticket-123", "asset_root": str(root),
            "in_scope_paths": ["."]
        }), encoding="utf-8")
        scope = load_scope(scope_path)
        rows = list(_iter_files(root, scope))
        assert rows and rows[0][0].name == ".env.example"
        assert rows[0][2] is None
