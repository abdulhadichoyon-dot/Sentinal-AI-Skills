#!/usr/bin/env python3
"""Build a validated Sentinel ZIP release and SHA-256 sidecar using stdlib only."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

IGNORED_DIRS = {
    ".git", ".pytest_cache", "__pycache__", ".venv", "venv", "node_modules",
    ".next", ".mypy_cache", ".ruff_cache", ".tox", "dist", "build",
}


def package_version(root: Path) -> str:
    skill = (root / "SKILL.md").read_text(encoding="utf-8")
    match = re.search(r"(?m)^version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$", skill)
    if not match:
        raise ValueError("Could not read a semantic version from SKILL.md frontmatter")
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    if not re.search(rf'(?m)^version = "{re.escape(match.group(1))}"$', pyproject):
        raise ValueError("SKILL.md and pyproject.toml versions do not match")
    return match.group(1)


def source_files(root: Path) -> list[Path]:
    selected: list[Path] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in IGNORED_DIRS or part.endswith('.egg-info') or part.endswith('.dist-info') for part in relative.parts):
            continue
        if path.is_symlink():
            raise ValueError(f"Refusing to package symlink: {relative.as_posix()}")
        if not path.is_file() or relative.as_posix() in {"PACKAGE-MANIFEST.json"} or path.suffix == ".pyc":
            continue
        name = path.name.lower()
        sensitive = (
            name in {".env", ".env.local", ".env.production", ".env.development", "id_rsa", "id_ed25519", "credentials.json", "secrets.json", "secret.json", "service-account.json", "service_account.json"}
            or name.startswith((".env.", "secrets.", "secret.", "credentials.", "service-account-", "service_account_"))
            or path.suffix.lower() in {".pem", ".key", ".p12", ".pfx", ".p8", ".pk8", ".jks", ".keystore", ".kdbx"}
        ) and name != ".env.example"
        if sensitive:
            raise ValueError(f"Refusing to package potentially sensitive file: {relative.as_posix()}")
        selected.append(path)
    return selected


def build(root: Path, output_dir: Path) -> tuple[Path, Path, int]:
    root = root.resolve(strict=True)
    if output_dir == root or root in output_dir.parents:
        raise ValueError("Output directory must be outside the Sentinel package directory")
    output_dir.mkdir(parents=True, exist_ok=True)
    version = package_version(root)
    files = source_files(root)
    records = []
    for path in files:
        data = path.read_bytes()
        records.append({
            "path": path.relative_to(root).as_posix(),
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    manifest = {
        "name": "Sentinel AI Universal",
        "version": version,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "file_count": len(records),
        "files": records,
    }
    (root / "PACKAGE-MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    sys.path.insert(0, str(root))
    from sentinel_core.validate import validate_package

    errors = validate_package(root)
    if errors:
        raise ValueError("Package validation failed:\n" + "\n".join(errors))

    archive = output_dir / f"{root.name}-{version}.zip"
    sidecar = output_dir / f"{archive.name}.sha256"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        for path in [*files, root / "PACKAGE-MANIFEST.json"]:
            if path.is_file():
                bundle.write(path, arcname=f"{root.name}/{path.relative_to(root).as_posix()}")
    with zipfile.ZipFile(archive, "r") as bundle:
        bad_member = bundle.testzip()
        if bad_member is not None:
            raise ValueError(f"ZIP integrity check failed at: {bad_member}")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sidecar.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    return archive, sidecar, len(records)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a validated Sentinel AI release archive")
    parser.add_argument("--root", default=".", help="Sentinel package root (default: current directory)")
    parser.add_argument("--output-dir", required=True, help="Output directory outside the package tree")
    args = parser.parse_args()
    try:
        archive, sidecar, count = build(Path(args.root), Path(args.output_dir).expanduser().resolve())
        print(f"Validated release: {archive}")
        print(f"Manifested source files: {count}")
        print(f"SHA-256 sidecar: {sidecar}")
        return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
