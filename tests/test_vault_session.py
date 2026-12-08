import os

import pytest
from PySide6.QtWidgets import QApplication, QMessageBox

import vault
from vault import VaultWindow


@pytest.fixture(scope="module")
def qt_app():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window_with_test_storage(tmp_path, monkeypatch, qt_app):
    monkeypatch.setattr(vault, "VAULT_FILE", tmp_path / "vault.pvlt")
    monkeypatch.setattr(vault, "create_encrypted_backup", lambda: None)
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
