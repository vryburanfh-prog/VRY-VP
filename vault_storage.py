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


def create_encrypted_backup(source: Path, backup_dir: Path, max_backups: int = 30):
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
    atomic_write(target, source.read_bytes())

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
