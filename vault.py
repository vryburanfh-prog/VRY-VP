import copy
import json
import logging
import os
import re
import secrets
import string
import sys
import time
from pathlib import Path

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QFormLayout,
    QLabel, QLineEdit, QPushButton, QMessageBox, QDialog, QTableWidget,
    QTableWidgetItem, QHeaderView, QComboBox, QTextEdit, QAbstractItemView, QCheckBox,
    QFileDialog
)
from PySide6.QtCore import Qt, QTimer, QEvent, QObject
import pyotp
from filelock import FileLock, Timeout
from vault_state import clipboard_matches_expected, validate_attempt_state, vault_setup_state
from vault_crypto import MAX_VAULT_FILE_BYTES, decrypt_payload, encrypt_payload
from vault_paths import has_portable_marker, resolve_data_directory
from vault_storage import (
    atomic_write,
    create_encrypted_backup as create_backup_file,
    read_bounded_file,
    replace_recovery_pair,
    recover_pending_recovery_transaction,
)
from vault_recovery import (
    MAX_RECOVERY_BLOB_BYTES,
    create_recovery_envelope,
    recover_master_password,
)

# Preserve existing v0.4 data, allow explicit portable mode, and keep new
# frozen installations out of protected application-install directories.
if getattr(sys, "frozen", False):
    APP_HOME = Path(sys.executable).resolve().parent
else:
    APP_HOME = Path(__file__).resolve().parent

DATA_DIR = resolve_data_directory(
    APP_HOME,
    is_frozen=bool(getattr(sys, "frozen", False)),
    portable_marker_exists=has_portable_marker(
        APP_HOME,
        Path(getattr(sys, "_MEIPASS")) if getattr(sys, "_MEIPASS", None) else None,
    ),
    legacy_data_exists=(APP_HOME / "Vault Data").is_dir(),
    local_appdata=os.environ.get("LOCALAPPDATA"),
)
VAULT_FILE = DATA_DIR / "vault.pvlt"
CONFIG_FILE = DATA_DIR / "vault_config.json"
ATTEMPT_FILE = DATA_DIR / "login_attempts.json"
BACKUP_FILE = DATA_DIR / "vault.pvlt.pre_v3_backup"
BACKUP_DIR = DATA_DIR / "Backups"
RECOVERY_FILE = DATA_DIR / "vault.recovery"
RECOVERY_TRANSACTION_FILE = DATA_DIR / "vault.recovery.transaction"
MAX_BACKUPS = 30

def read_attempt_state():
    if not ATTEMPT_FILE.exists():
        return {"failures": 0, "locked_until": 0}
    try:
        state = json.loads(ATTEMPT_FILE.read_text("utf-8"))
        return validate_attempt_state(state, time.time())
    except Exception:
        # Corrupt persisted state must not silently reset the local delay.
        locked_until = time.time() + 900
        try:
            write_attempt_state(9, locked_until)
        except OSError as exc:
            logging.warning("Could not persist normalized authentication lockout state: %s", exc)
        return {"failures": 9, "locked_until": locked_until}


def write_attempt_state(failures: int, locked_until: float = 0):
    atomic_write(ATTEMPT_FILE, json.dumps(
        {"failures": failures, "locked_until": locked_until},
        indent=2
    ).encode("utf-8"))


def password_strength(password: str) -> tuple[str, int]:
    if not password:
        return "Not set", 0
    score = 0
    score += min(len(password) // 4, 4)
    score += bool(re.search(r"[a-z]", password))
    score += bool(re.search(r"[A-Z]", password))
    score += bool(re.search(r"\d", password))
    score += bool(re.search(r"[^A-Za-z0-9]", password))
    if len(password) >= 16:
        score += 1
    if len(password) >= 20 and len(set(password)) >= 10:
        score += 1
    score = min(int(score), 10)
    if score <= 3:
        return "Weak", score
    if score <= 6:
        return "Fair", score
    if score <= 8:
        return "Strong", score
    return "Very strong", score


def duplicate_password_count(entries: list) -> int:
    seen = set()
    duplicates = set()
    for entry in entries:
        password = entry.get("password", "")
        if not password:
            continue
        if password in seen:
            duplicates.add(password)
        else:
            seen.add(password)
    return sum(1 for entry in entries if entry.get("password", "") in duplicates)


def create_encrypted_backup():
    return create_backup_file(
        VAULT_FILE, BACKUP_DIR, MAX_BACKUPS, max_source_bytes=MAX_VAULT_FILE_BYTES
    )


def error(parent, title, message):
    QMessageBox.critical(parent, title, message)

class SetupDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Create Portable Personal Vault")
        self.setMinimumWidth(450)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Create a unique vault username and a strong master password."))
        form = QFormLayout()
        self.username = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.confirm = QLineEdit()
        self.confirm.setEchoMode(QLineEdit.Password)
        form.addRow("Vault username:", self.username)
        form.addRow("Master password:", self.password)
        form.addRow("Confirm password:", self.confirm)
        layout.addLayout(form)
        btn = QPushButton("Create vault")
        btn.clicked.connect(self.create)
        layout.addWidget(btn)
        self.result_data = None

    def create(self):
        u, p = self.username.text().strip(), self.password.text()
        if len(u) < 3:
            error(self, "Invalid username", "Use at least 3 characters.")
            return
        if len(p) < 14:
            error(self, "Weak password", "Use at least 14 characters. A unique passphrase is recommended.")
            return
        if p != self.confirm.text():
            error(self, "Mismatch", "The master passwords do not match.")
            return
        secret = pyotp.random_base32()
        self.result_data = (u, p, secret)
        self.accept()

class LoginDialog(QDialog):
    def __init__(self, username):
        super().__init__()
        self.expected_username = username
        self.setWindowTitle("Unlock Personal Vault")
        self.setMinimumWidth(410)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Enter your three authentication factors."))
        form = QFormLayout()
        self.username = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.otp = QLineEdit()
        self.otp.setMaxLength(6)
        self.otp.setPlaceholderText("6-digit authenticator code")
        form.addRow("Username:", self.username)
        form.addRow("Master password:", self.password)
        form.addRow("Authenticator code:", self.otp)
        layout.addLayout(form)
        self.status = QLabel("")
        layout.addWidget(self.status)
        btn = QPushButton("Unlock")
        btn.clicked.connect(self.try_login)
        layout.addWidget(btn)
        recover = QPushButton("Forgot master password? Recover with key")
        recover.clicked.connect(self.request_recovery)
        layout.addWidget(recover)
        self.recovery_requested = False
        self.payload = None
        self.salt = None
        self.master_password = None
        self.vault_version = None

    def request_recovery(self):
        self.recovery_requested = True
        self.accept()

    def try_login(self):
        state = read_attempt_state()
        now = time.time()
        if state["locked_until"] > now:
            remaining = int(state["locked_until"] - now)
            self.status.setText(f"Login temporarily delayed. Try again in {remaining} seconds.")
            return

        username_ok = secrets.compare_digest(self.username.text().strip(), self.expected_username)
        try:
            payload, salt, version = decrypt_payload(read_bounded_file(VAULT_FILE, MAX_VAULT_FILE_BYTES), self.password.text())
            otp_ok = pyotp.TOTP(payload["totp_secret"]).verify(self.otp.text().strip(), valid_window=1)
        except Exception:
            payload, salt, version, otp_ok = None, None, None, False
        if not username_ok or not otp_ok:
            failures = state["failures"] + 1
            delay = min(15 * 60, 2 ** min(failures, 9))
            write_attempt_state(failures, time.time() + delay)
            self.status.setText(f"Authentication failed. Next attempt delayed by {delay} seconds.")
            return

        write_attempt_state(0, 0)
        self.payload, self.salt, self.vault_version = payload, salt, version
        self.master_password = self.password.text()
        self.accept()

class RecoveryDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Recover Personal Vault")
        self.setMinimumWidth(480)
        layout = QVBoxLayout(self)
        notice = QLabel(
            "Enter the offline recovery key and choose a new master password. "
            "Your authenticator app is still required for normal sign-in. "
            "Backups made before this reset remain encrypted with the previous password; "
            "a fresh backup will be created under the replacement password."
        )
        notice.setWordWrap(True)
        layout.addWidget(notice)
        form = QFormLayout()
        self.recovery_key = QLineEdit()
        self.recovery_key.setPlaceholderText("Paste your offline recovery key")
        self.new_password = QLineEdit()
        self.new_password.setEchoMode(QLineEdit.Password)
        self.confirm_password = QLineEdit()
        self.confirm_password.setEchoMode(QLineEdit.Password)
        form.addRow("Recovery key:", self.recovery_key)
        form.addRow("New master password:", self.new_password)
        form.addRow("Confirm new password:", self.confirm_password)
        layout.addLayout(form)
        row = QHBoxLayout()
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        recover = QPushButton("Recover and reset password")
        recover.clicked.connect(self.recover)
        row.addWidget(cancel)
        row.addWidget(recover)
        layout.addLayout(row)
        self.new_recovery_key = None
        self.post_reset_backup_created = False
        self.post_reset_backup_error = None

    def recover(self):
        new_password = self.new_password.text()
        if len(new_password) < 14:
            error(self, "Weak password", "Use at least 14 characters. A unique passphrase is recommended.")
            return
        if new_password != self.confirm_password.text():
            error(self, "Mismatch", "The new master passwords do not match.")
            return

        attempt_state = read_attempt_state()
        now = time.time()
        if attempt_state["locked_until"] > now:
            remaining = int(attempt_state["locked_until"] - now)
            error(self, "Recovery temporarily delayed", f"Try again in {remaining} seconds.")
            return

        try:
            envelope = read_bounded_file(RECOVERY_FILE, MAX_RECOVERY_BLOB_BYTES)
            old_password = recover_master_password(envelope, self.recovery_key.text().strip())
            old_blob = read_bounded_file(VAULT_FILE, MAX_VAULT_FILE_BYTES)
            payload, _old_salt, _version = decrypt_payload(old_blob, old_password)
            new_salt = secrets.token_bytes(16)
            new_blob = encrypt_payload(payload, new_password, new_salt)
            new_envelope, new_recovery_key = create_recovery_envelope(new_password)

            # Require a verified encrypted backup before changing either live file.
            if create_encrypted_backup() is None:
                raise OSError("A safety backup could not be created.")
            replace_recovery_pair(
                VAULT_FILE,
                RECOVERY_FILE,
                RECOVERY_TRANSACTION_FILE,
                new_blob,
                new_envelope,
            )
            # Backup creation happens after the credential pair is committed. Its
            # failure must never be reported as a failed password reset, because the
            # old recovery key has already been invalidated.
            try:
                self.post_reset_backup_created = create_encrypted_backup() is not None
                if not self.post_reset_backup_created:
                    self.post_reset_backup_error = "The vault file was not available for backup."
            except Exception as backup_exc:
                self.post_reset_backup_error = str(backup_exc)
                logging.warning("Could not create the post-reset encrypted backup: %s", backup_exc)

            try:
                write_attempt_state(0, 0)
            except OSError as exc:
                logging.warning("Could not clear authentication delay after recovery: %s", exc)
            self.new_recovery_key = new_recovery_key
            if not self.post_reset_backup_created:
                QMessageBox.warning(
                    self,
                    "Password reset completed — backup needs attention",
                    "Your password reset succeeded and your new recovery key is ready. "
                    "However, a new backup under the replacement password could not be created. "
                    "Use Backup now after unlocking the vault.\n\n"
                    + (self.post_reset_backup_error or "Unknown backup error.")
                )
            QMessageBox.information(
                self, "Password reset",
                "Your vault has been re-encrypted with the new master password. "
                "Your authenticator app remains required for normal sign-in. "
                "A new recovery key will be displayed next."
            )
            self.accept()
        except Exception as exc:
            failures = attempt_state["failures"] + 1
            delay = min(15 * 60, 2 ** min(failures, 9))
            try:
                write_attempt_state(failures, time.time() + delay)
            except OSError as state_exc:
                logging.warning("Could not persist recovery attempt delay: %s", state_exc)
            logging.warning("Personal Vault recovery attempt failed: %s", exc)
            error(
                self, "Recovery failed",
                f"The recovery key was rejected or recovery could not complete. "
                f"Try again after {delay} seconds if the key was incorrect."
            )


class RecoveryKeyDialog(QDialog):
    def __init__(self, recovery_key):
        super().__init__()
        self.setWindowTitle("Save your Personal Vault recovery key")
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        warning = QLabel(
            "This key is shown only now. Store it offline, separately from this computer "
            "and the Vault Data folder. Anyone with this key can recover your master password. "
            "Do not email it or save it beside the vault."
        )
        warning.setWordWrap(True)
        layout.addWidget(warning)
        self.key_text = QTextEdit()
        self.key_text.setReadOnly(True)
        self.key_text.setPlainText(recovery_key)
        self.key_text.setMaximumHeight(75)
        layout.addWidget(self.key_text)
        copy = QPushButton("Copy recovery key")
        copy.clicked.connect(lambda: self.copy_recovery_key(recovery_key))
        layout.addWidget(copy)
        self.confirm = QCheckBox("I have stored this recovery key somewhere safe and separate.")
        layout.addWidget(self.confirm)
        finish = QPushButton("Finish")
        finish.setEnabled(False)
        self.confirm.toggled.connect(finish.setEnabled)
        finish.clicked.connect(self.accept)
        layout.addWidget(finish)

    def copy_recovery_key(self, recovery_key):
        clipboard = QApplication.clipboard()
        clipboard.setText(recovery_key)
        # Do not leave this account-recovery credential in the clipboard indefinitely.
        QTimer.singleShot(
            30_000,
            lambda expected=recovery_key: self.clear_recovery_clipboard_if_unchanged(expected)
        )

    def clear_recovery_clipboard_if_unchanged(self, expected):
        clipboard = QApplication.clipboard()
        if clipboard_matches_expected(clipboard.text(), expected):
            clipboard.clear()

    def reject(self):
        if not self.confirm.isChecked():
            QMessageBox.warning(
                self, "Recovery key not stored",
                "Please copy and safely store the recovery key before finishing setup. "
                "Keep it separate from this computer and the vault data folder."
            )
            return
        super().reject()


class EntryDialog(QDialog):
    def __init__(self, entry=None, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Edit account" if entry else "Add account")
        self.setMinimumWidth(460)
        entry = entry or {}
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.category = QComboBox()
        self.category.setEditable(True)
        self.category.addItems(["Email", "Banking", "Social Media", "Work", "Shopping", "Cloud", "Other"])
        if entry.get("category"):
            self.category.setCurrentText(entry["category"])
        self.title = QLineEdit(entry.get("title", ""))
        self.website = QLineEdit(entry.get("website", ""))
        self.username = QLineEdit(entry.get("username", ""))
        self.password = QLineEdit(entry.get("password", ""))
        self.password.setEchoMode(QLineEdit.Password)
        self.strength_label = QLabel("")
        self.password.textChanged.connect(self.update_strength)
        self.update_strength(self.password.text())
        self.notes = QTextEdit()
        self.notes.setPlainText(entry.get("notes", ""))
        form.addRow("Category:", self.category)
        form.addRow("Account name:", self.title)
        form.addRow("Website / URL:", self.website)
        form.addRow("Username / email:", self.username)
        form.addRow("Password:", self.password)
        form.addRow("Strength:", self.strength_label)
        form.addRow("Notes:", self.notes)
        layout.addLayout(form)
        row = QHBoxLayout()
        show = QCheckBox("Show password")
        show.toggled.connect(lambda v: self.password.setEchoMode(QLineEdit.Normal if v else QLineEdit.Password))
        row.addWidget(show)
        row.addStretch()
        cancel, save = QPushButton("Cancel"), QPushButton("Save")
        cancel.clicked.connect(self.reject)
        save.clicked.connect(self.accept)
        row.addWidget(cancel)
        row.addWidget(save)
        layout.addLayout(row)

    def update_strength(self, value):
        label, score = password_strength(value)
        self.strength_label.setText(f"{label} ({score}/10)")

    def value(self):
        return {
            "category": self.category.currentText().strip(),
            "title": self.title.text().strip(),
            "website": self.website.text().strip(),
            "username": self.username.text().strip(),
            "password": self.password.text(),
            "notes": self.notes.toPlainText()
        }

class VaultWindow(QMainWindow):
    def __init__(self, username, password, payload, salt):
        super().__init__()
        self.username, self.master_password = username, password
        self.payload, self.salt = payload, salt
        self.setWindowTitle("Personal Vault")
        self.resize(1050, 650)
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        top = QHBoxLayout()
        heading = QLabel("PERSONAL VAULT")
        heading.setStyleSheet("font-size:20px;font-weight:700;")
        top.addWidget(heading)
        self.summary = QLabel("")
        top.addWidget(self.summary)
        top.addStretch()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search accounts...")
        self.search.textChanged.connect(self.refresh)
        top.addWidget(self.search)
        add = QPushButton("+ Add account")
        add.clicked.connect(self.add_entry)
        top.addWidget(add)
        lock = QPushButton("Lock vault")
        lock.clicked.connect(self.close)
        top.addWidget(lock)
        layout.addLayout(top)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Category", "Account", "Website", "Username", "Password"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setSortIndicatorShown(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.doubleClicked.connect(self.edit_selected)
        layout.addWidget(self.table)

        actions = QHBoxLayout()
        for label, callback in [
            ("Edit selected", self.edit_selected),
            ("Delete selected", self.delete_selected),
            ("Copy username", lambda: self.copy_selected("username")),
            ("Copy password", lambda: self.copy_selected("password")),
            ("Generate password", self.generate_password),
            ("Backup now", self.backup_now),
            ("Restore backup", self.restore_backup),
            ("Regenerate recovery key", self.regenerate_recovery_key)
        ]:
            b = QPushButton(label)
            b.clicked.connect(callback)
            actions.addWidget(b)
        layout.addLayout(actions)

        self.clipboard_value = None
        self.clip_timer = QTimer(self)
        self.clip_timer.setSingleShot(True)
        self.clip_timer.timeout.connect(self.clear_clipboard_if_unchanged)
        self.refresh()
        self.idle_timer = QTimer(self)
        self.idle_timer.setSingleShot(True)
        self.idle_timer.timeout.connect(self.close)
        self.reset_idle()

    def reset_idle(self):
        self.idle_timer.start(5 * 60 * 1000)

    def save(self):
        # An unlocked session must never recreate a vault that disappeared or
        # overwrite the active vault unless its exact before-image is backed up.
        if not VAULT_FILE.is_file():
            raise OSError(
                "The active vault file is missing. The current in-memory data was not written; "
                "restore the vault file from a known-good backup before continuing."
            )
        before_image = read_bounded_file(VAULT_FILE, MAX_VAULT_FILE_BYTES)
        backup_path = create_encrypted_backup()
        if backup_path is None:
            raise OSError(
                "A safety backup could not be created. The active vault was not changed."
            )
        backup_path = Path(backup_path)
        if not backup_path.is_file() or read_bounded_file(
            backup_path, MAX_VAULT_FILE_BYTES
        ) != before_image:
            raise OSError(
                "The safety backup could not be verified against the active vault. "
                "The active vault was not changed."
            )
        if read_bounded_file(VAULT_FILE, MAX_VAULT_FILE_BYTES) != before_image:
            raise OSError(
                "The active vault changed while saving. The newer file was not overwritten."
            )
        atomic_write(
            VAULT_FILE,
            encrypt_payload(self.payload, self.master_password, self.salt)
        )

    def save_payload_change(self, previous_payload):
        """Persist a UI edit or restore the in-memory before-image on failure."""
        try:
            self.save()
        except Exception as exc:
            self.payload = previous_payload
            self.refresh()
            error(
                self,
                "Save failed",
                "The change was not saved. Your previous in-memory vault data has been restored. "
                "Resolve the storage or backup problem and try again.\n\n" + str(exc),
            )
            return False
        self.refresh()
        return True

    def refresh(self):
        q = self.search.text().lower()
        entries = self.payload.get("entries", [])
        matches = [(i, e) for i, e in enumerate(entries) if q in json.dumps(e, ensure_ascii=False).lower()]
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(matches))
        for row, (idx, e) in enumerate(matches):
            vals = [e.get("category", ""), e.get("title", ""), e.get("website", ""), e.get("username", ""), "••••••••"]
            for col, val in enumerate(vals):
                item = QTableWidgetItem(val)
                item.setData(Qt.UserRole, idx)
                self.table.setItem(row, col, item)
        self.table.setSortingEnabled(True)
        entries = self.payload.get("entries", [])
        weak = sum(1 for e in entries if password_strength(e.get("password", ""))[1] <= 3 and e.get("password"))
        duplicates = duplicate_password_count(entries)
        self.summary.setText(
            f"Accounts: {len(entries)}  |  Weak: {weak}  |  Duplicate: {duplicates}"
        )

    def selected_index(self):
        rows = self.table.selectionModel().selectedRows()
        return self.table.item(rows[0].row(), 0).data(Qt.UserRole) if rows else None

    def add_entry(self):
        d = EntryDialog(parent=self)
        if d.exec():
            v = d.value()
            if not v["title"]:
                error(self, "Missing name", "Enter an account name.")
                return
            if v["password"] and any(e.get("password") == v["password"] for e in self.payload.get("entries", [])):
                if QMessageBox.question(self, "Duplicate password",
                    "This password is already used by another account. Save it anyway?") != QMessageBox.Yes:
                    return
            previous_payload = copy.deepcopy(self.payload)
            self.payload.setdefault("entries", []).append(v)
            self.save_payload_change(previous_payload)

    def edit_selected(self):
        i = self.selected_index()
        if i is None:
            return
        d = EntryDialog(self.payload["entries"][i], self)
        if d.exec():
            v = d.value()
            if not v["title"]:
                error(self, "Missing name", "Enter an account name.")
                return
            if v["password"] and any(
                j != i and e.get("password") == v["password"]
                for j, e in enumerate(self.payload.get("entries", []))
            ):
                if QMessageBox.question(self, "Duplicate password",
                    "This password is already used by another account. Save it anyway?") != QMessageBox.Yes:
                    return
            previous_payload = copy.deepcopy(self.payload)
            self.payload["entries"][i] = v
            self.save_payload_change(previous_payload)

    def delete_selected(self):
        i = self.selected_index()
        if i is not None and QMessageBox.question(self, "Delete", "Permanently delete this account?") == QMessageBox.Yes:
            previous_payload = copy.deepcopy(self.payload)
            del self.payload["entries"][i]
            self.save_payload_change(previous_payload)

    def clear_clipboard_if_unchanged(self):
        clipboard = QApplication.clipboard()
        if clipboard_matches_expected(clipboard.text(), self.clipboard_value):
            clipboard.clear()
        self.clipboard_value = None

    def copy_selected(self, field):
        i = self.selected_index()
        if i is None:
            return
        self.clipboard_value = self.payload["entries"][i].get(field, "")
        QApplication.clipboard().setText(self.clipboard_value)
        self.clip_timer.start(30000)
        QMessageBox.information(self, "Copied", "Copied to clipboard. It will clear in 30 seconds.")

    def regenerate_recovery_key(self):
        answer = QMessageBox.question(
            self, "Regenerate recovery key",
            "This creates a new recovery key and invalidates any previously saved recovery key. "
            "You must store the new key separately. Continue?"
        )
        if answer != QMessageBox.Yes:
            return
        try:
            envelope, recovery_key = create_recovery_envelope(self.master_password)
            # Stage the new key first. Keep the current recovery envelope valid
            # unless the user confirms they have stored the replacement key.
            dialog = RecoveryKeyDialog(recovery_key)
            if not dialog.exec():
                return
            atomic_write(RECOVERY_FILE, envelope)
            QMessageBox.information(
                self,
                "Recovery key updated",
                "The new recovery key is now active. Any previously saved recovery key is invalid."
            )
        except Exception as exc:
            error(
                self,
                "Recovery key update failed",
                "The existing recovery key remains active unless the replacement was saved successfully.\n\n"
                + str(exc)
            )

    def backup_now(self):
        try:
            target = create_encrypted_backup()
            if target:
                QMessageBox.information(self, "Backup created",
                    f"Encrypted backup saved to:\n{target}")
            else:
                QMessageBox.warning(self, "No vault", "No vault file was found to back up.")
        except Exception as exc:
            error(self, "Backup failed", str(exc))

    def restore_backup(self):
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        filename, _ = QFileDialog.getOpenFileName(
            self, "Select encrypted vault backup", str(BACKUP_DIR),
            "Personal Vault backups (*.pvlt);;All files (*.*)"
        )
        if not filename:
            return
        try:
            backup_blob = read_bounded_file(filename, MAX_VAULT_FILE_BYTES)
            restored_payload, restored_salt, _ = decrypt_payload(
                backup_blob, self.master_password
            )
            if not isinstance(restored_payload, dict) or not isinstance(restored_payload.get("entries", []), list):
                raise ValueError("The selected backup does not contain a valid account list.")
            answer = QMessageBox.question(
                self, "Restore backup",
                "Restore this backup? Your current vault will be backed up first. "
                "Changes made after this backup was created will be replaced."
            )
            if answer != QMessageBox.Yes:
                return
            current_before_image = read_bounded_file(
                VAULT_FILE, MAX_VAULT_FILE_BYTES
            )
            pre_restore_backup = create_encrypted_backup()
            if pre_restore_backup is None:
                raise OSError(
                    "A safety backup could not be created. The current vault was not changed."
                )
            pre_restore_backup = Path(pre_restore_backup)
            if (
                not pre_restore_backup.is_file()
                or read_bounded_file(
                    pre_restore_backup, MAX_VAULT_FILE_BYTES
                ) != current_before_image
            ):
                raise OSError(
                    "The pre-restore safety backup could not be verified against "
                    "the current vault. The current vault was not changed."
                )
            if read_bounded_file(
                VAULT_FILE, MAX_VAULT_FILE_BYTES
            ) != current_before_image:
                raise OSError(
                    "The active vault changed while preparing the restore. "
                    "The newer file was not overwritten."
                )
            atomic_write(VAULT_FILE, backup_blob)
            self.payload, self.salt = restored_payload, restored_salt
            self.refresh()
            QMessageBox.information(self, "Restore complete", "The selected backup has been restored.")
        except Exception as exc:
            error(self, "Restore failed",
                  "The backup could not be restored. Check that it belongs to this vault and is not damaged.\n\n"
                  + str(exc))

    def generate_password(self):
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}"
        value = "".join(secrets.choice(alphabet) for _ in range(24))
        self.clipboard_value = value
        QApplication.clipboard().setText(value)
        self.clip_timer.start(30000)
        QMessageBox.information(self, "Generated", "A 24-character password was copied. Clipboard clears in 30 seconds.")

    def closeEvent(self, event):
        while True:
            try:
                self.save()
                break
            except Exception as exc:
                choice = QMessageBox.critical(
                    self,
                    "Vault save failed",
                    "The latest vault changes could not be saved. The vault will remain open.\n\n"
                    + str(exc)
                    + "\n\nResolve the storage or backup problem, then try closing again.",
                    QMessageBox.Retry | QMessageBox.Cancel,
                    QMessageBox.Retry
                )
                if choice == QMessageBox.Retry:
                    continue
                event.ignore()
                return
        # Do not leave a vault-copied secret in the system clipboard after locking.
        self.clip_timer.stop()
        self.clear_clipboard_if_unchanged()
        self.master_password = None
        super().closeEvent(event)

class VaultActivityFilter(QObject):
    """Reset inactivity timeout for input in the vault window and child dialogs."""

    ACTIVITY_EVENTS = {
        QEvent.Type.MouseButtonPress,
        QEvent.Type.KeyPress,
        QEvent.Type.Wheel,
        QEvent.Type.TouchBegin,
    }

    def __init__(self, window, on_activity):
        super().__init__(window)
        self.window = window
        self.on_activity = on_activity

    def eventFilter(self, watched, event):
        if event.type() in self.ACTIVITY_EVENTS and isinstance(watched, QWidget):
            if watched is self.window or self.window.isAncestorOf(watched):
                self.on_activity()
        return False


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        error(
            None,
            "Vault data folder unavailable",
            "Personal Vault cannot create or access its data folder. "
            "Choose a writable portable folder or check your Windows account permissions.\n\n"
            + str(exc)
        )
        return

    # Hold an exclusive lock for the entire session to prevent stale concurrent writes.
    process_lock = FileLock(str(DATA_DIR / ".vault.lock"), timeout=0)
    try:
        process_lock.acquire()
    except Timeout:
        error(
            None,
            "Vault already open",
            "Another Personal Vault instance is already using this data folder. "
            "Close that instance before opening the vault again."
        )
        return
    except OSError as exc:
        error(
            None,
            "Vault storage unavailable",
            "Personal Vault cannot lock or access the selected data folder. "
            "Check that the folder is writable and not blocked by another application.\n\n"
            + str(exc)
        )
        return

    # A reset interrupted by power loss or process termination is rolled back
    # before any login or recovery attempt can observe a mismatched file pair.
    try:
        recover_pending_recovery_transaction(
            VAULT_FILE, RECOVERY_FILE, RECOVERY_TRANSACTION_FILE
        )
    except Exception as exc:
        error(
            None,
            "Vault recovery transaction needs attention",
            "An interrupted password reset could not be safely rolled back. "
            "Do not modify the Vault Data folder. Preserve it and seek controlled recovery.\n\n"
            + str(exc)
        )
        return

    setup_state = vault_setup_state(CONFIG_FILE.exists(), VAULT_FILE.exists())
    if setup_state == "incomplete":
        error(
            None,
            "Vault recovery required",
            "The vault data is incomplete: either the configuration file or encrypted vault file is missing. "
            "For safety, Personal Vault will not initialize a new vault or overwrite the remaining file. "
            "Restore the missing file from a trusted backup or recover the original Vault Data folder."
        )
        return

    if setup_state == "new":
        setup = SetupDialog()
        if not setup.exec() or not setup.result_data:
            return
        username, password, totp_secret = setup.result_data
        salt = secrets.token_bytes(16)
        payload = {"entries": [], "totp_secret": totp_secret}
        recovery_blob, recovery_key = create_recovery_envelope(password)
        atomic_write(VAULT_FILE, encrypt_payload(payload, password, salt))
        atomic_write(CONFIG_FILE, json.dumps({"username": username}, indent=2).encode())
        atomic_write(RECOVERY_FILE, recovery_blob)
        RecoveryKeyDialog(recovery_key).exec()
        QMessageBox.information(
            None, "Set up authenticator",
            "Add this secret to Google Authenticator, Microsoft Authenticator, or another TOTP app:\n\n"
            + totp_secret
            + "\n\nAccount: " + username
            + "\nIssuer: Personal Vault"
            + "\n\nStore the secret safely. It is also inside your encrypted vault."
        )

    try:
        config = json.loads(CONFIG_FILE.read_text("utf-8"))
        username = config["username"]
        if not isinstance(username, str) or not 3 <= len(username) <= 128:
            raise ValueError("Invalid vault username.")
    except Exception:
        error(None, "Configuration error", "Cannot read the portable vault configuration.")
        return

    while True:
        login = LoginDialog(username)
        if not login.exec():
            return
        if not login.recovery_requested:
            break
        recovery = RecoveryDialog()
        if recovery.exec() and recovery.new_recovery_key:
            RecoveryKeyDialog(recovery.new_recovery_key).exec()

    if not RECOVERY_FILE.exists():
        try:
            recovery_blob, recovery_key = create_recovery_envelope(login.master_password)
            atomic_write(RECOVERY_FILE, recovery_blob)
            RecoveryKeyDialog(recovery_key).exec()
        except Exception as exc:
            error(
                None, "Recovery setup unavailable",
                "The vault opened successfully, but a recovery key could not be created. "
                "Keep your master password safe and create a recovery key before relying on this vault.\n\n"
                + str(exc)
            )

    if login.vault_version == 2:
        try:
            if not BACKUP_FILE.exists():
                atomic_write(BACKUP_FILE, read_bounded_file(VAULT_FILE, MAX_VAULT_FILE_BYTES))
            atomic_write(VAULT_FILE, encrypt_payload(
                login.payload, login.master_password, login.salt
            ))
        except Exception as exc:
            error(None, "Upgrade error",
                  "Your existing vault opened, but the security upgrade could not be saved. "
                  "Keep a backup and try again. Details: " + str(exc))
            return

    window = VaultWindow(username, login.master_password, login.payload, login.salt)
    activity_filter = VaultActivityFilter(window, window.reset_idle)
    app.installEventFilter(activity_filter)
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
