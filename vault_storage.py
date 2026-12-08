"""Crash-conscious local file storage primitives."""

import logging
import os
import tempfile
from datetime import datetime
from pathlib import Path


def atomic_write(path: Path, data: bytes) -> None:
    """Write bytes to a sibling temp file and atomically replace the destination.

    The destination remains untouched if writing, flushing, or replacement fails.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="pv_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.remove(temp_name)


def read_bounded_file(path: Path, max_bytes: int) -> bytes:
    """Read a file only when its size is within a caller-supplied limit."""
    path = Path(path)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("File size limit must be a non-negative integer.")
    if path.stat().st_size > max_bytes:
        raise ValueError("File exceeds the supported size limit.")
    data = path.read_bytes()
    if len(data) > max_bytes:
        raise ValueError("File exceeds the supported size limit.")
    return data


def create_encrypted_backup(
    source: Path, backup_dir: Path, max_backups: int = 30, max_source_bytes: int | None = None
):
    """Create an atomic byte-for-byte backup and prune oldest backups.

    The source is expected to be an already-encrypted vault file. A cleanup
    failure is logged but does not invalidate the newly written backup.
    """
    source = Path(source)
    backup_dir = Path(backup_dir)
    if not source.is_file():
        return None
    if isinstance(max_backups, bool) or not isinstance(max_backups, int) or max_backups < 1:
        raise ValueError("Backup retention must be a positive integer.")

    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    target = backup_dir / f"vault_{stamp}.pvlt"
    source_data = source.read_bytes() if max_source_bytes is None else read_bounded_file(source, max_source_bytes)
    atomic_write(target, source_data)

    backups = sorted(
        backup_dir.glob("vault_*.pvlt"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    for old in backups[max_backups:]:
        try:
            old.unlink()
        except OSError as exc:
            logging.warning("Could not prune old encrypted backup %s: %s", old, exc)
    return target
