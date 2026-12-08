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



RECOVERY_TRANSACTION_MAGIC = b"PVTX1"
MAX_RECOVERY_TRANSACTION_BYTES = 51 *  1024 * 1024


def _encode_recovery_transaction(old_vault: bytes, old_recovery: bytes) -> bytes:
    if not isinstance(old_vault, bytes) or not isinstance(old_recovery, bytes):
        raise ValueError("Recovery transaction before-images must be bytes.")
    if len(old_vault) > 50 * 1024 * 1024 + 49 or len(old_recovery) > 2048:
        raise ValueError("Recovery transaction before-image exceeds the supported size.")
    return (
        RECOVERY_TRANSACTION_MAGIC
        + len(old_vault).to_bytes(8, "big")
        + len(old_recovery).to_bytes(8, "big")
        + old_vault
        + old_recovery
    )


def _decode_recovery_transaction(blob: bytes) -> tuple[bytes, bytes]:
    if not isinstance(blob, bytes) or len(blob) < 21 or not blob.startswith(RECOVERY_TRANSACTION_MAGIC):
        raise ValueError("Recovery transaction journal is damaged.")
    vault_size = int.from_bytes(blob[5:13], "big")
    recovery_size = int.from_bytes(blob[13:21], "big")
    if vault_size == 0 or recovery_size == 0:
        raise ValueError("Recovery transaction journal contains an empty before-image.")
    if vault_size > 50 * 1024 * 1024 + 49 or recovery_size > 2048:
        raise ValueError("Recovery transaction journal exceeds the supported size.")
    if len(blob) != 21 + vault_size + recovery_size:
        raise ValueError("Recovery transaction journal is incomplete.")
    return blob[21:21 + vault_size], blob[21 + vault_size:]


def recover_pending_recovery_transaction(
    vault_path: Path, recovery_path: Path, journal_path: Path
) -> bool:
    """Restore the previous matching vault/recovery pair after an interrupted reset."""
    journal_path = Path(journal_path)
    if not journal_path.exists():
        return False
    journal = read_bounded_file(journal_path, MAX_RECOVERY_TRANSACTION_BYTES)
    old_vault, old_recovery = _decode_recovery_transaction(journal)
    atomic_write(vault_path, old_vault)
    atomic_write(recovery_path, old_recovery)
    if Path(vault_path).read_bytes() != old_vault or Path(recovery_path).read_bytes() != old_recovery:
        raise OSError("Recovery transaction rollback verification failed.")
    journal_path.unlink()
    return True


def replace_recovery_pair(
    vault_path: Path,
    recovery_path: Path,
    journal_path: Path,
    new_vault: bytes,
    new_recovery: bytes,
) -> None:
    """Replace both recovery-related files with a crash-recoverable before-image journal."""
    vault_path, recovery_path, journal_path = map(Path, (vault_path, recovery_path, journal_path))
    old_vault = read_bounded_file(vault_path, 50 * 1024 * 1024 + 49)
    old_recovery = read_bounded_file(recovery_path, 2048)
    journal = _encode_recovery_transaction(old_vault, old_recovery)
    atomic_write(journal_path, journal)
    try:
        atomic_write(vault_path, new_vault)
        atomic_write(recovery_path, new_recovery)
        if vault_path.read_bytes() != new_vault or recovery_path.read_bytes() != new_recovery:
            raise OSError("Recovery transaction write verification failed.")
        journal_path.unlink()
    except Exception:
        # Keep the journal if rollback itself fails; startup will retry before login.
        try:
            atomic_write(vault_path, old_vault)
            atomic_write(recovery_path, old_recovery)
            if vault_path.read_bytes() != old_vault or recovery_path.read_bytes() != old_recovery:
                raise OSError("Recovery transaction rollback verification failed.")
            journal_path.unlink()
        except Exception:
            raise OSError(
                "Password reset was interrupted and automatic rollback could not be verified. "
                "Do not modify the vault files; restart Personal Vault to retry recovery."
            )
        raise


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
