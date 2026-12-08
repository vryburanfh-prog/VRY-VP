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
