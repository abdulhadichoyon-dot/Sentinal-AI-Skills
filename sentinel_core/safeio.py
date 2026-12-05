"""Safe local output helpers that never overwrite existing paths."""
from __future__ import annotations
import os
from pathlib import Path


def write_new_text(path: str | Path, content: str, *, encoding: str = "utf-8") -> None:
    """Create a new text file exclusively; never truncate existing files or follow a final symlink."""
    target = Path(path).expanduser()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(target, flags, 0o600)
    except FileExistsError as exc:
        raise FileExistsError(f"Refusing to overwrite existing output path: {target}") from exc
    try:
        with os.fdopen(descriptor, "w", encoding=encoding, newline="") as handle:
            descriptor = -1
            handle.write(content)
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        raise
