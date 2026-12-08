import os

import pytest
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox

import vault
from vault import VaultWindow


@pytest.fixture(scope="module")
def qt_app():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window_with_test_storage(tmp_path, monkeypatch, qt_app):
    active_file = tmp_path / "vault.pvlt"
    backup_dir = tmp_path / "Backups"
    active_file.write_bytes(b"initial encrypted vault")
    monkeypatch.setattr(vault, "VAULT_FILE", active_file)
    monkeypatch.setattr(vault, "BACKUP_DIR", backup_dir)

    def create_test_backup():
        backup_dir.mkdir(parents=True, exist_ok=True)
        target = backup_dir / "fixture-before-image.pvlt"
        target.write_bytes(active_file.read_bytes())
        return target

    monkeypatch.setattr(vault, "create_encrypted_backup", create_test_backup)
    monkeypatch.setattr(vault, "encrypt_payload", lambda *_args: b"test encrypted vault")
    window = VaultWindow(
        "test-user",
        "test master password",
        {"totp_secret": "A" * 32, "entries": []},
        b"0123456789abcdef",
    )
    yield window
    if window.isVisible():
        window.close()


def test_save_fails_closed_when_safety_backup_is_unavailable(
    window_with_test_storage, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    before = active_file.read_bytes()
    encrypted_calls = []
    monkeypatch.setattr(vault, "create_encrypted_backup", lambda: None)
    monkeypatch.setattr(
        vault,
        "encrypt_payload",
        lambda *_args: encrypted_calls.append(True) or b"replacement vault",
    )

    with pytest.raises(OSError, match="safety backup could not be created"):
        window.save()

    assert active_file.read_bytes() == before
    assert encrypted_calls == []


def test_save_refuses_to_recreate_a_missing_active_vault(
    window_with_test_storage, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    active_file.unlink()
    monkeypatch.setattr(
        vault,
        "encrypt_payload",
        lambda *_args: pytest.fail("must not encrypt or recreate a missing vault"),
    )

    with pytest.raises(OSError, match="active vault file is missing"):
        window.save()

    assert not active_file.exists()


def test_save_rejects_a_backup_that_does_not_match_the_active_vault(
    window_with_test_storage, tmp_path, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    before = active_file.read_bytes()
    wrong_backup = tmp_path / "wrong-backup.pvlt"
    wrong_backup.write_bytes(b"different encrypted bytes")
    monkeypatch.setattr(vault, "create_encrypted_backup", lambda: wrong_backup)
    monkeypatch.setattr(
        vault,
        "encrypt_payload",
        lambda *_args: pytest.fail("must not encrypt when backup verification fails"),
    )

    with pytest.raises(OSError, match="could not be verified"):
        window.save()

    assert active_file.read_bytes() == before


def test_save_replaces_vault_only_after_verified_before_image(
    window_with_test_storage
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    backup_file = vault.BACKUP_DIR / "fixture-before-image.pvlt"
    before = active_file.read_bytes()

    window.save()

    assert backup_file.read_bytes() == before
    assert active_file.read_bytes() == b"test encrypted vault"


def test_payload_change_restores_before_image_when_save_fails(
    window_with_test_storage, monkeypatch
):
    window = window_with_test_storage
    original_payload = {
        "totp_secret": "A" * 32,
        "entries": [{"title": "Original", "password": "secret"}],
    }
    window.payload = {
        "totp_secret": "A" * 32,
        "entries": [{"title": "Unsaved mutation", "password": "changed"}],
    }
    errors = []
    monkeypatch.setattr(window, "save", lambda: (_ for _ in ()).throw(OSError("disk full")))
    monkeypatch.setattr(vault, "error", lambda _p, title, message: errors.append((title, message)))

    assert not window.save_payload_change(original_payload)

    assert window.payload == original_payload
    assert errors and errors[0][0] == "Save failed"
    assert "previous in-memory vault data has been restored" in errors[0][1]


def test_payload_change_keeps_new_data_after_successful_save(
    window_with_test_storage, monkeypatch
):
    window = window_with_test_storage
    saved = []
    monkeypatch.setattr(window, "save", lambda: saved.append(True))
    new_payload = {"totp_secret": "A" * 32, "entries": [{"title": "New"}]}
    window.payload = new_payload

    assert window.save_payload_change({"totp_secret": "A" * 32, "entries": []})

    assert window.payload is new_payload
    assert saved == [True]


def test_session_close_clears_vault_secret_from_clipboard(window_with_test_storage, qt_app):
    window = window_with_test_storage
    clipboard = QApplication.clipboard()
    clipboard.setText("vault secret")
    window.clipboard_value = "vault secret"

    window.close()

    assert clipboard.text() == ""
    assert window.master_password is None


def test_session_close_preserves_unrelated_clipboard_content(window_with_test_storage, qt_app):
    window = window_with_test_storage
    clipboard = QApplication.clipboard()
    clipboard.setText("new unrelated content")
    window.clipboard_value = "previous vault secret"

    window.close()

    assert clipboard.text() == "new unrelated content"


def test_close_cancel_keeps_vault_window_open_after_save_failure(
    window_with_test_storage, qt_app, monkeypatch
):
    window = window_with_test_storage
    original_save = window.save
    window.show()
    qt_app.processEvents()

    def fail_save():
        raise OSError("simulated disk failure")

    monkeypatch.setattr(window, "save", fail_save)
    monkeypatch.setattr(
        QMessageBox,
        "critical",
        lambda *_args, **_kwargs: QMessageBox.Cancel,
    )

    assert window.close() is False
    assert window.isVisible()
    assert window.master_password == "test master password"

    # Restore a working save path so fixture cleanup can close the window.
    monkeypatch.setattr(window, "save", original_save)
    assert window.close() is True


def test_close_retry_repeats_save_and_closes_only_after_success(
    window_with_test_storage, qt_app, monkeypatch
):
    window = window_with_test_storage
    window.show()
    qt_app.processEvents()
    attempts = []

    def fail_once_then_save():
        attempts.append("attempt")
        if len(attempts) == 1:
            raise OSError("simulated transient disk failure")
        return None

    monkeypatch.setattr(window, "save", fail_once_then_save)
    monkeypatch.setattr(
        QMessageBox,
        "critical",
        lambda *_args, **_kwargs: QMessageBox.Retry,
    )

    assert window.close() is True
    assert len(attempts) == 2
    assert not window.isVisible()
    assert window.master_password is None



def _prepare_restore_dialog(monkeypatch, backup_file):
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda *_args, **_kwargs: (str(backup_file), ""),
    )
    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *_args, **_kwargs: QMessageBox.Yes,
    )


def test_restore_backup_does_not_replace_vault_when_pre_restore_backup_fails(
    window_with_test_storage, tmp_path, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    active_file.write_bytes(b"current encrypted vault")
    backup_file = tmp_path / "selected-backup.pvlt"
    backup_file.write_bytes(b"selected encrypted backup")
    original_payload = window.payload
    original_salt = window.salt
    restored_payload = {"totp_secret": "B" * 32, "entries": [{"title": "restored"}]}
    _prepare_restore_dialog(monkeypatch, backup_file)
    monkeypatch.setattr(
        vault,
        "decrypt_payload",
        lambda *_args: (restored_payload, b"fedcba9876543210", 3),
    )
    errors = []
    monkeypatch.setattr(
        vault,
        "error",
        lambda _parent, title, message: errors.append((title, message)),
    )

    def fail_backup():
        raise OSError("simulated pre-restore backup failure")

    monkeypatch.setattr(vault, "create_encrypted_backup", fail_backup)
    writes = []
    original_atomic_write = vault.atomic_write

    def track_write(path, data):
        writes.append((path, data))
        return original_atomic_write(path, data)

    monkeypatch.setattr(vault, "atomic_write", track_write)

    window.restore_backup()

    assert active_file.read_bytes() == b"current encrypted vault"
    assert window.payload is original_payload
    assert window.salt == original_salt
    assert writes == []
    assert errors and errors[0][0] == "Restore failed"


def test_restore_backup_rejects_unverified_pre_restore_backup(
    window_with_test_storage, tmp_path, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    current_blob = b"current encrypted vault"
    active_file.write_bytes(current_blob)
    selected = tmp_path / "selected-backup.pvlt"
    selected.write_bytes(b"selected encrypted backup")
    wrong_backup = tmp_path / "wrong-before-image.pvlt"
    wrong_backup.write_bytes(b"not the current vault")
    original_payload, original_salt = window.payload, window.salt
    restored_payload = {"totp_secret": "B" * 32, "entries": []}
    _prepare_restore_dialog(monkeypatch, selected)
    monkeypatch.setattr(
        vault, "decrypt_payload",
        lambda *_args: (restored_payload, b"fedcba9876543210", 3),
    )
    monkeypatch.setattr(vault, "create_encrypted_backup", lambda: wrong_backup)
    errors = []
    monkeypatch.setattr(vault, "error", lambda _p, title, message: errors.append((title, message)))
    writes = []
    original_write = vault.atomic_write

    def track_write(path, data):
        writes.append((path, data))
        return original_write(path, data)

    monkeypatch.setattr(vault, "atomic_write", track_write)
    window.restore_backup()

    assert active_file.read_bytes() == current_blob
    assert window.payload is original_payload
    assert window.salt is original_salt
    assert writes == []
    assert errors and "could not be verified" in errors[0][1]


def test_restore_backup_refuses_to_overwrite_vault_changed_during_backup(
    window_with_test_storage, tmp_path, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    current_blob = b"current encrypted vault"
    externally_updated = b"external newer vault"
    active_file.write_bytes(current_blob)
    selected = tmp_path / "selected-backup.pvlt"
    selected.write_bytes(b"selected encrypted backup")
    backup = tmp_path / "verified-before-image.pvlt"
    backup.write_bytes(current_blob)
    original_payload, original_salt = window.payload, window.salt
    restored_payload = {"totp_secret": "B" * 32, "entries": []}
    _prepare_restore_dialog(monkeypatch, selected)
    monkeypatch.setattr(
        vault, "decrypt_payload",
        lambda *_args: (restored_payload, b"fedcba9876543210", 3),
    )

    def mutate_during_backup():
        active_file.write_bytes(externally_updated)
        return backup

    monkeypatch.setattr(vault, "create_encrypted_backup", mutate_during_backup)
    errors = []
    monkeypatch.setattr(vault, "error", lambda _p, title, message: errors.append((title, message)))
    writes = []
    original_write = vault.atomic_write

    def track_write(path, data):
        writes.append((path, data))
        return original_write(path, data)

    monkeypatch.setattr(vault, "atomic_write", track_write)
    window.restore_backup()

    assert active_file.read_bytes() == externally_updated
    assert window.payload is original_payload
    assert window.salt is original_salt
    assert writes == []
    assert errors and "changed while preparing the restore" in errors[0][1]


def test_restore_backup_write_failure_preserves_current_vault_and_session(
    window_with_test_storage, tmp_path, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    current_blob = b"current encrypted vault"
    backup_blob = b"selected encrypted backup"
    active_file.write_bytes(current_blob)
    backup_file = tmp_path / "selected-backup.pvlt"
    backup_file.write_bytes(backup_blob)
    backup_target = tmp_path / "Backups" / "pre-restore.pvlt"
    backup_target.parent.mkdir()
    backup_target.write_bytes(current_blob)
    original_payload = window.payload
    original_salt = window.salt
    restored_payload = {"totp_secret": "B" * 32, "entries": [{"title": "restored"}]}
    _prepare_restore_dialog(monkeypatch, backup_file)
    monkeypatch.setattr(
        vault,
        "decrypt_payload",
        lambda *_args: (restored_payload, b"fedcba9876543210", 3),
    )
    monkeypatch.setattr(vault, "create_encrypted_backup", lambda: backup_target)
    errors = []
    monkeypatch.setattr(
        vault,
        "error",
        lambda _parent, title, message: errors.append((title, message)),
    )
    original_atomic_write = vault.atomic_write

    def fail_restore_write(path, data):
        if path == active_file and data == backup_blob:
            raise OSError("simulated restore replacement failure")
        return original_atomic_write(path, data)

    monkeypatch.setattr(vault, "atomic_write", fail_restore_write)

    window.restore_backup()

    assert active_file.read_bytes() == current_blob
    assert backup_target.read_bytes() == current_blob
    assert window.payload is original_payload
    assert window.salt == original_salt
    assert errors and errors[0][0] == "Restore failed"



def test_restore_backup_success_updates_file_and_unlocked_session(
    window_with_test_storage, tmp_path, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    current_blob = b"current encrypted vault"
    backup_blob = b"selected encrypted backup"
    active_file.write_bytes(current_blob)
    backup_file = tmp_path / "selected-backup.pvlt"
    backup_file.write_bytes(backup_blob)
    backup_target = vault.BACKUP_DIR / "pre-restore.pvlt"
    restored_payload = {
        "totp_secret": "B" * 32,
        "entries": [{"category": "Work", "title": "Restored record"}],
    }
    _prepare_restore_dialog(monkeypatch, backup_file)
    monkeypatch.setattr(
        vault,
        "decrypt_payload",
        lambda *_args: (restored_payload, b"fedcba9876543210", 3),
    )

    def create_pre_restore_backup():
        backup_target.parent.mkdir(parents=True, exist_ok=True)
        backup_target.write_bytes(active_file.read_bytes())
        return backup_target

    monkeypatch.setattr(vault, "create_encrypted_backup", create_pre_restore_backup)
    monkeypatch.setattr(QMessageBox, "information", lambda *_args, **_kwargs: QMessageBox.Ok)
    errors = []
    monkeypatch.setattr(
        vault,
        "error",
        lambda _parent, title, message: errors.append((title, message)),
    )

    window.restore_backup()

    assert active_file.read_bytes() == backup_blob
    assert backup_target.read_bytes() == current_blob
    assert window.payload is restored_payload
    assert window.salt == b"fedcba9876543210"
    assert errors == []



def test_restore_backup_does_not_replace_vault_when_pre_restore_backup_is_missing(
    window_with_test_storage, tmp_path, monkeypatch
):
    window = window_with_test_storage
    active_file = vault.VAULT_FILE
    current_blob = b"current encrypted vault"
    backup_blob = b"selected encrypted backup"
    active_file.write_bytes(current_blob)
    backup_file = tmp_path / "selected-backup.pvlt"
    backup_file.write_bytes(backup_blob)
    original_payload = window.payload
    original_salt = window.salt
    restored_payload = {"totp_secret": "B" * 32, "entries": []}
    _prepare_restore_dialog(monkeypatch, backup_file)
    monkeypatch.setattr(
        vault,
        "decrypt_payload",
        lambda *_args: (restored_payload, b"fedcba9876543210", 3),
    )
    monkeypatch.setattr(vault, "create_encrypted_backup", lambda: None)
    errors = []
    monkeypatch.setattr(
        vault,
        "error",
        lambda _parent, title, message: errors.append((title, message)),
    )
    writes = []
    original_atomic_write = vault.atomic_write

    def track_write(path, data):
        writes.append((path, data))
        return original_atomic_write(path, data)

    monkeypatch.setattr(vault, "atomic_write", track_write)

    window.restore_backup()

    assert active_file.read_bytes() == current_blob
    assert window.payload is original_payload
    assert window.salt is original_salt
    assert writes == []
    assert errors and errors[0][0] == "Restore failed"
    assert "safety backup could not be created" in errors[0][1]
