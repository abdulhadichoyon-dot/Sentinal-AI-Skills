import hashlib
import json
from pathlib import Path

import pytest
from sentinel_core.validate import validate_manifest


def make_manifest_tree(root: Path, files: dict[str, bytes]):
    files = {"SKILL.md": b"---\nname: sentinel-ai-universal\nversion: 1.0.1\n---\n", **files}
    records = []
    for relative, data in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        records.append({"path": relative, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    (root / "PACKAGE-MANIFEST.json").write_text(json.dumps({"name": "Sentinel AI Universal", "version": "1.0.1", "file_count": len(records), "files": records}), encoding="utf-8")


def test_manifest_ignores_generated_python_egg_info(tmp_path):
    make_manifest_tree(tmp_path, {"module.py": b"print('ok')\n"})
    metadata = tmp_path / "sentinel_ai_universal.egg-info"
    metadata.mkdir()
    (metadata / "PKG-INFO").write_text("generated build metadata", encoding="utf-8")
    assert validate_manifest(tmp_path) == []


def test_manifest_rejects_a_symlink_entry(tmp_path):
    make_manifest_tree(tmp_path, {"module.py": b"print('ok')\n"})
    (tmp_path / "linked.py").symlink_to(tmp_path / "module.py")
    manifest = json.loads((tmp_path / "PACKAGE-MANIFEST.json").read_text())
    manifest["files"].append({"path": "linked.py", "size_bytes": 12, "sha256": hashlib.sha256(b"print('ok')\n").hexdigest()})
    manifest["file_count"] += 1
    (tmp_path / "PACKAGE-MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert any("must not be a symlink" in error for error in validate_manifest(tmp_path))
