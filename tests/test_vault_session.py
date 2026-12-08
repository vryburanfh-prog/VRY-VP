import os

import pytest
from PySide6.QtWidgets import QApplication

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
