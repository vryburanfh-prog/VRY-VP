import pytest

import vault_storage


def test_atomic_write_replaces_existing_file(tmp_path):
    target = tmp_path / "vault.pvlt"
    target.write_bytes(b"old encrypted bytes")

    vault_storage.atomic_write(target, b"new encrypted bytes")

    assert target.read_bytes() == b"new encrypted bytes"
    assert list(tmp_path.glob("pv_*")) == []


def test_atomic_write_preserves_original_when_replace_fails(tmp_path, monkeypatch):
    target = tmp_path / "vault.pvlt"
    target.write_bytes(b"original vault")

    def fail_replace(source, destination):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(vault_storage.os, "replace", fail_replace)

    with pytest.raises(OSError, match="simulated replace failure"):
        vault_storage.atomic_write(target, b"uncommitted data")

    assert target.read_bytes() == b"original vault"
    assert list(tmp_path.glob("pv_*")) == []


def test_atomic_write_cleans_temp_file_when_fsync_fails(tmp_path, monkeypatch):
    target = tmp_path / "vault.pvlt"
    target.write_bytes(b"original vault")

    def fail_fsync(_fd):
        raise OSError("simulated disk flush failure")

    monkeypatch.setattr(vault_storage.os, "fsync", fail_fsync)

    with pytest.raises(OSError, match="simulated disk flush failure"):
        vault_storage.atomic_write(target, b"uncommitted data")

    assert target.read_bytes() == b"original vault"
    assert list(tmp_path.glob("pv_*")) == []


def test_encrypted_backup_copies_source_and_enforces_retention(tmp_path):
    source = tmp_path / "vault.pvlt"
    backup_dir = tmp_path / "Backups"
    source.write_bytes(b"encrypted vault bytes")
    backup_dir.mkdir()

    oldest = backup_dir / "vault_oldest.pvlt"
    middle = backup_dir / "vault_middle.pvlt"
    oldest.write_bytes(b"old")
    middle.write_bytes(b"middle")
    import os
    os.utime(oldest, (1, 1))
    os.utime(middle, (2, 2))

    created = vault_storage.create_encrypted_backup(source, backup_dir, max_backups=2)

    assert created is not None
    assert created.read_bytes() == source.read_bytes()
    retained = list(backup_dir.glob("vault_*.pvlt"))
    assert len(retained) == 2
    assert oldest not in retained
    assert middle in retained


def test_encrypted_backup_returns_none_when_source_missing(tmp_path):
    assert vault_storage.create_encrypted_backup(
        tmp_path / "missing.pvlt", tmp_path / "Backups"
    ) is None


@pytest.mark.parametrize("limit", [0, -1, True, 1.5])
def test_encrypted_backup_rejects_invalid_retention_limit(tmp_path, limit):
    source = tmp_path / "vault.pvlt"
    source.write_bytes(b"encrypted")

    with pytest.raises(ValueError, match="positive integer"):
        vault_storage.create_encrypted_backup(source, tmp_path / "Backups", limit)


def test_bounded_read_rejects_oversized_file_before_reading(tmp_path, monkeypatch):
    target = tmp_path / "oversized.pvlt"
    target.write_bytes(b"x" * 11)

    def unexpected_read(_path):
        raise AssertionError("oversized file should be rejected before read_bytes")

    monkeypatch.setattr(type(target), "read_bytes", unexpected_read)

    with pytest.raises(ValueError, match="supported size limit"):
        vault_storage.read_bounded_file(target, 10)


def test_bounded_read_accepts_file_at_limit(tmp_path):
    target = tmp_path / "vault.pvlt"
    target.write_bytes(b"12345")

    assert vault_storage.read_bounded_file(target, 5) == b"12345"


@pytest.mark.parametrize("limit", [-1, True, 1.5])
def test_bounded_read_rejects_invalid_limit(tmp_path, limit):
    target = tmp_path / "vault.pvlt"
    target.write_bytes(b"data")

    with pytest.raises(ValueError, match="non-negative integer"):
        vault_storage.read_bounded_file(target, limit)



def test_recovery_pair_transaction_commits_both_files(tmp_path):
    vault = tmp_path / "vault.pvlt"
    recovery = tmp_path / "vault.recovery"
    journal = tmp_path / "vault.recovery.transaction"
    vault.write_bytes(b"old encrypted vault")
    recovery.write_bytes(b"old encrypted envelope")

    vault_storage.replace_recovery_pair(
        vault, recovery, journal, b"new encrypted vault", b"new encrypted envelope"
    )

    assert vault.read_bytes() == b"new encrypted vault"
    assert recovery.read_bytes() == b"new encrypted envelope"
    assert not journal.exists()


def test_recovery_pair_transaction_rolls_back_when_second_write_fails(tmp_path, monkeypatch):
    vault = tmp_path / "vault.pvlt"
    recovery = tmp_path / "vault.recovery"
    journal = tmp_path / "vault.recovery.transaction"
    old_vault, old_recovery = b"old vault", b"old envelope"
    new_vault, new_recovery = b"new vault", b"new envelope"
    vault.write_bytes(old_vault)
    recovery.write_bytes(old_recovery)
    original_atomic_write = vault_storage.atomic_write
    failed = False

    def fail_new_recovery_once(path, data):
        nonlocal failed
        if path == recovery and data == new_recovery and not failed:
            failed = True
            raise OSError("simulated second-file write failure")
        return original_atomic_write(path, data)

    monkeypatch.setattr(vault_storage, "atomic_write", fail_new_recovery_once)

    with pytest.raises(OSError, match="second-file write failure"):
        vault_storage.replace_recovery_pair(
            vault, recovery, journal, new_vault, new_recovery
        )

    assert vault.read_bytes() == old_vault
    assert recovery.read_bytes() == old_recovery
    assert not journal.exists()


def test_startup_rolls_back_interrupted_recovery_transaction(tmp_path):
    vault = tmp_path / "vault.pvlt"
    recovery = tmp_path / "vault.recovery"
    journal = tmp_path / "vault.recovery.transaction"
    old_vault, old_recovery = b"old vault", b"old envelope"
    vault.write_bytes(b"partially updated vault")
    recovery.write_bytes(b"old envelope")
    journal.write_bytes(vault_storage._encode_recovery_transaction(old_vault, old_recovery))

    assert vault_storage.recover_pending_recovery_transaction(vault, recovery, journal)
    assert vault.read_bytes() == old_vault
    assert recovery.read_bytes() == old_recovery
    assert not journal.exists()


@pytest.mark.parametrize(
    "vault_size,recovery_size",
    [(0, 1), (1, 0), (0, 0)],
)
def test_recovery_journal_rejects_empty_before_images(tmp_path, vault_size, recovery_size):
    vault = tmp_path / "vault.pvlt"
    recovery = tmp_path / "vault.recovery"
    journal = tmp_path / "vault.recovery.transaction"
    vault.write_bytes(b"valid current vault")
    recovery.write_bytes(b"valid current envelope")
    malformed = (
        vault_storage.RECOVERY_TRANSACTION_MAGIC
        + vault_size.to_bytes(8, "big")
        + recovery_size.to_bytes(8, "big")
        + (b"x" * vault_size)
        + (b"y" * recovery_size)
    )
    journal.write_bytes(malformed)

    with pytest.raises(ValueError, match="empty before-image"):
        vault_storage.recover_pending_recovery_transaction(vault, recovery, journal)

    assert journal.exists()
    assert vault.read_bytes() == b"valid current vault"
    assert recovery.read_bytes() == b"valid current envelope"


def test_damaged_recovery_journal_fails_closed_and_is_preserved(tmp_path):
    vault = tmp_path / "vault.pvlt"
    recovery = tmp_path / "vault.recovery"
    journal = tmp_path / "vault.recovery.transaction"
    vault.write_bytes(b"vault")
    recovery.write_bytes(b"envelope")
    journal.write_bytes(b"damaged journal")

    with pytest.raises(ValueError, match="journal is damaged"):
        vault_storage.recover_pending_recovery_transaction(vault, recovery, journal)

    assert journal.exists()
    assert vault.read_bytes() == b"vault"
    assert recovery.read_bytes() == b"envelope"



def test_failed_immediate_rollback_keeps_journal_for_next_startup(tmp_path, monkeypatch):
    vault = tmp_path / "vault.pvlt"
    recovery = tmp_path / "vault.recovery"
    journal = tmp_path / "vault.recovery.transaction"
    old_vault, old_recovery = b"old vault", b"old envelope"
    new_vault, new_recovery = b"new vault", b"new envelope"
    vault.write_bytes(old_vault)
    recovery.write_bytes(old_recovery)
    original_atomic_write = vault_storage.atomic_write

    def fail_commit_and_rollback(path, data):
        if path == recovery and data == new_recovery:
            raise OSError("simulated recovery write failure")
        if path == vault and data == old_vault:
            raise OSError("simulated rollback failure")
        return original_atomic_write(path, data)

    monkeypatch.setattr(vault_storage, "atomic_write", fail_commit_and_rollback)

    with pytest.raises(OSError, match="automatic rollback could not be verified"):
        vault_storage.replace_recovery_pair(
            vault, recovery, journal, new_vault, new_recovery
        )

    assert journal.exists()
    monkeypatch.setattr(vault_storage, "atomic_write", original_atomic_write)
    assert vault_storage.recover_pending_recovery_transaction(vault, recovery, journal)
    assert vault.read_bytes() == old_vault
    assert recovery.read_bytes() == old_recovery
    assert not journal.exists()
