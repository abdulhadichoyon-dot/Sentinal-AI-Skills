"""Content-addressed artifact receipts. Integrity receipts are not digital signatures."""
from __future__ import annotations
import hashlib, json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_ARTIFACT_BYTES = 10 * 1024 * 1024


def sha256_file(path: str | Path, max_bytes: int = MAX_ARTIFACT_BYTES) -> str:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ValueError("Artifact must be a regular non-symlink file")
    size = p.stat().st_size
    if size > max_bytes:
        raise ValueError(f"Artifact exceeds {max_bytes} byte limit")
    digest = hashlib.sha256()
    with p.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_receipt(path: str | Path, artifact_type: str, source_ref: str, tool_id: str = "sentinel-core") -> dict[str, Any]:
    if not artifact_type.strip() or not source_ref.strip() or not tool_id.strip():
        raise ValueError("artifact_type, source_ref and tool_id are required")
    p = Path(path)
    return {
        "receipt_version": "1",
        "artifact_name": p.name,
        "artifact_type": artifact_type,
        "sha256": sha256_file(p),
        "source_ref": source_ref,
        "producer": tool_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "integrity_only": True,
        "signature_status": "unsigned",
        "warning": "A SHA-256 receipt detects changes only when the expected digest is trusted; it does not authenticate the producer.",
    }


def verify_receipt(path: str | Path, receipt: dict[str, Any]) -> bool:
    if not isinstance(receipt, dict) or receipt.get("receipt_version") != "1":
        return False
    expected = receipt.get("sha256")
    if not isinstance(expected, str) or len(expected) != 64:
        return False
    try:
        actual = sha256_file(path)
    except (OSError, ValueError):
        return False
    return hashlib.compare_digest(actual, expected.lower()) if hasattr(hashlib, "compare_digest") else actual == expected.lower()
