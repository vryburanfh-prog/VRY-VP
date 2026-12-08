import json
import os
import re
import secrets
import string
import sys
import tempfile
import time
from pathlib import Path
from datetime import datetime

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QFormLayout,
    QLabel, QLineEdit, QPushButton, QMessageBox, QDialog, QTableWidget,
    QTableWidgetItem, QHeaderView, QComboBox, QTextEdit, QAbstractItemView, QCheckBox,
    QFileDialog
)
from PySide6.QtCore import Qt, QTimer, QEvent
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type
import pyotp
from filelock import FileLock, Timeout
from vault_state import MAX_VAULT_PAYLOAD_BYTES, validate_vault_payload, vault_setup_state

# Portable paths: data lives beside the EXE or source script.
if getattr(sys, "frozen", False):
    APP_HOME = Path(sys.executable).resolve().parent
else:
    APP_HOME = Path(__file__).resolve().parent

DATA_DIR = APP_HOME / "Vault Data"
VAULT_FILE = DATA_DIR / "vault.pvlt"
CONFIG_FILE = DATA_DIR / "vault_config.json"
ATTEMPT_FILE = DATA_DIR / "login_attempts.json"
BACKUP_FILE = DATA_DIR / "vault.pvlt.pre_v3_backup"
BACKUP_DIR = DATA_DIR / "Backups"
MAX_BACKUPS = 30
MAGIC_V2 = b"PVLT2"
MAGIC_V3 = b"PVLT3"
AAD_V2 = b"PersonalVault:portable:v2"
AAD_V3 = b"PersonalVault:portable:v3"

def derive_key(password: str, salt: bytes, version: int = 3) -> bytes:
    # PVLT2 compatibility: 64 MiB. PVLT3: 128 MiB Argon2id.
    memory_cost = 65536 if version == 2 else 131072
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=memory_cost,
        parallelism=2,
        hash_len=32,
        type=Type.ID
    )


def encrypt_payload(payload: dict, password: str, salt: bytes) -> bytes:
    key = derive_key(password, salt, version=3)
    nonce = secrets.token_bytes(12)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return MAGIC_V3 + salt + nonce + AESGCM(key).encrypt(nonce, raw, AAD_V3)


def decrypt_payload(blob: bytes, password: str) -> tuple[dict, bytes, int]:
    if len(blob) < 45:
        raise ValueError("Invalid or damaged vault file.")
    if blob.startswith(MAGIC_V2):
        version, aad = 2, AAD_V2
    elif blob.startswith(MAGIC_V3):
        version, aad = 3, AAD_V3
    else:
        raise ValueError("Unsupported or damaged vault file.")
    salt, nonce, ciphertext = blob[5:21], blob[21:33], blob[33:]
    key = derive_key(password, salt, version=version)
    if len(ciphertext) > MAX_VAULT_PAYLOAD_BYTES + 16:
        raise ValueError("Vault file exceeds the supported size limit.")
    raw = AESGCM(key).decrypt(nonce, ciphertext, aad)
    if len(raw) > MAX_VAULT_PAYLOAD_BYTES:
        raise ValueError("Vault payload exceeds the supported size limit.")
    payload = validate_vault_payload(json.loads(raw.decode("utf-8")))
    return payload, salt, version


def read_attempt_state():
    try:
        state = json.loads(ATTEMPT_FILE.read_text("utf-8"))
        return {"failures": max(0, int(state.get("failures", 0))),
                "locked_until": max(0, float(state.get("locked_until", 0)))}
    except Exception:
        return {"failures": 0, "locked_until": 0}


def write_attempt_state(failures: int, locked_until: float = 0):
    atomic_write(ATTEMPT_FILE, json.dumps(
        {"failures": failures, "locked_until": locked_until},
        indent=2
    ).encode("utf-8"))


def atomic_write(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix="pv_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.remove(temp)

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
    if not VAULT_FILE.exists():
        return None
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    target = BACKUP_DIR / f"vault_{stamp}.pvlt"
    atomic_write(target, VAULT_FILE.read_bytes())
    backups = sorted(BACKUP_DIR.glob("vault_*.pvlt"), key=lambda f: f.stat().st_mtime, reverse=True)
    for old in backups[MAX_BACKUPS:]:
        try:
            old.unlink()
        except OSError:
            pass
    return target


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
        self.payload = None
        self.salt = None
        self.master_password = None
        self.vault_version = None

    def try_login(self):
        state = read_attempt_state()
        now = time.time()
        if state["locked_until"] > now:
            remaining = int(state["locked_until"] - now)
            self.status.setText(f"Login temporarily delayed. Try again in {remaining} seconds.")
            return

        username_ok = secrets.compare_digest(self.username.text().strip(), self.expected_username)
        try:
            payload, salt, version = decrypt_payload(VAULT_FILE.read_bytes(), self.password.text())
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
            ("Restore backup", self.restore_backup)
        ]:
            b = QPushButton(label)
            b.clicked.connect(callback)
            actions.addWidget(b)
        layout.addLayout(actions)

        self.clip_timer = QTimer(self)
        self.clip_timer.setSingleShot(True)
        self.clip_timer.timeout.connect(lambda: QApplication.clipboard().clear())
        self.refresh()
        self.idle_timer = QTimer(self)
        self.idle_timer.setSingleShot(True)
        self.idle_timer.timeout.connect(self.close)
        self.reset_idle()

    def reset_idle(self):
        self.idle_timer.start(5 * 60 * 1000)

    def event(self, event):
        result = super().event(event)
        if event.type() in (QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress):
            if hasattr(self, "idle_timer"):
                self.reset_idle()
        return result

    def save(self):
        if VAULT_FILE.exists():
            create_encrypted_backup()
        atomic_write(VAULT_FILE, encrypt_payload(self.payload, self.master_password, self.salt))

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
            self.payload.setdefault("entries", []).append(v)
            self.save()
            self.refresh()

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
            self.payload["entries"][i] = v
            self.save()
            self.refresh()

    def delete_selected(self):
        i = self.selected_index()
        if i is not None and QMessageBox.question(self, "Delete", "Permanently delete this account?") == QMessageBox.Yes:
            del self.payload["entries"][i]
            self.save()
            self.refresh()

    def copy_selected(self, field):
        i = self.selected_index()
        if i is None:
            return
        QApplication.clipboard().setText(self.payload["entries"][i].get(field, ""))
        self.clip_timer.start(30000)
        QMessageBox.information(self, "Copied", "Copied to clipboard. It will clear in 30 seconds.")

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
            backup_blob = Path(filename).read_bytes()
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
            create_encrypted_backup()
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
        self.master_password = None
        super().closeEvent(event)

def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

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
        atomic_write(VAULT_FILE, encrypt_payload(payload, password, salt))
        atomic_write(CONFIG_FILE, json.dumps({"username": username}, indent=2).encode())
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

    login = LoginDialog(username)
    if not login.exec():
        return
    if login.vault_version == 2:
        try:
            if not BACKUP_FILE.exists():
                atomic_write(BACKUP_FILE, VAULT_FILE.read_bytes())
            atomic_write(VAULT_FILE, encrypt_payload(
                login.payload, login.master_password, login.salt
            ))
        except Exception as exc:
            error(None, "Upgrade error",
                  "Your existing vault opened, but the security upgrade could not be saved. "
                  "Keep a backup and try again. Details: " + str(exc))
            return

    window = VaultWindow(username, login.master_password, login.payload, login.salt)
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
