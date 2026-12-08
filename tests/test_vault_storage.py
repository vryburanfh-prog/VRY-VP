import os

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
