PERSONAL VAULT v0.4 — WINDOWS PORTABLE PACKAGE

PORTABLE WINDOWS PACKAGE
- The downloadable Windows package is a ZIP containing a standalone folder-based application. Python does not need to be installed on the target PC.
- Extract the entire ZIP to a normal writable folder, such as Documents\\Personal Vault or a USB drive. Do not extract under Program Files.
- Keep PersonalVault.exe, the supporting _internal folder, portable.flag, and README.txt together.
- Double-click PersonalVault.exe to start. The first launch will ask you to create a vault and configure an authenticator app.
- The ZIP intentionally does not contain a vault, account records, passwords, TOTP secrets, or user backups.
- In portable mode, the encrypted vault is created in the "Vault Data" folder beside the EXE. Move or back up that entire folder together with the app folder.
- To move the vault to another compatible Windows PC, close the app and copy the entire portable folder. Keep a separate encrypted backup on another drive.
- For an existing v0.4 installation, first make a separate backup. Copy the existing "Vault Data" folder into the extracted portable app folder. Do not delete the original until you have opened the copied vault and verified your accounts.
- If the Windows security warning appears, do not bypass it blindly. Verify the package source and SHA-256 checksum first. This build is not code-signed.

Included features
- AES-256-GCM encrypted vault.
- Argon2id key derivation. PVLT3 uses 128 MiB memory cost.
- Username, master password, and authenticator code login.
- Compatible with existing PVLT2 and PVLT3 vault files.
- Existing v0.2 vaults migrate to PVLT3 on successful login.
- Sortable account table.
- Password generator and clipboard clearing after 30 seconds.
- Password strength feedback when adding or editing an account.
- Duplicate-password warnings.
- Encrypted timestamped backups, up to 30 retained backups.
- Manual Backup now and Restore backup controls.
- Dashboard counts for accounts, weak passwords, and duplicated passwords.
- Five-minute inactivity lock.

Upgrade instructions
1. Close Personal Vault.
2. Make a separate copy of your entire existing "Vault Data" folder.
3. Extract this package into a new folder, for example "Personal Vault v0.4".
4. Copy your existing "Vault Data" folder into the new folder.
5. Open PowerShell in the new folder.
6. Run:

   py -3 -m venv .venv
   .\\.venv\\Scripts\\python.exe -m pip install --upgrade pip
   .\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt
   .\\.venv\\Scripts\\python.exe -m pip install pyinstaller
   .\\.venv\\Scripts\\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed --name PersonalVault --icon=PersonalVault.ico vault.py

7. Run dist\\PersonalVault.exe.

Your existing vault data remains in the copied "Vault Data" folder.
Do not delete the old folder until you have opened the new EXE and verified your accounts.


Data location modes
- Existing v0.4 installations with a "Vault Data" folder beside the application continue using that folder. The app does not silently move existing vault data.
- A new frozen/EXE installation uses the current Windows user's Local AppData folder: "%LOCALAPPDATA%\\PersonalVault".
- To force portable mode, create an empty file named "portable.flag" beside the EXE. The app will then use a "Vault Data" folder beside the EXE.
- A portable package should include "portable.flag" in its root folder. Keep the EXE, marker, and "Vault Data" folder together when moving the package to another PC.
- The application and vault data folder must be writable. Do not place a portable data folder in a protected or read-only location such as "Program Files".
- The encrypted vault remains password-derived and is not tied to a specific Windows account or PC. Keep a separate encrypted backup before moving data.
- If an existing data folder is missing either "vault_config.json" or "vault.pvlt", the app stops and requests recovery rather than initializing over the remaining file.

Backup details
- Backups are encrypted copies of the vault file.
- The app creates a backup before saving changes and before restoring another backup.
- The app retains up to 30 timestamped backups in "Vault Data\\Backups".
- Use "Backup now" to create a manual backup.
- Use "Restore backup" to restore a selected backup.
- A restored backup replaces the current vault contents. The current vault is backed up first.
- Keep a separate backup copy on another drive. Backups stored beside the vault do not protect against drive failure or loss.

Security limitations
- The authenticator code is checked after vault decryption. It does not independently encrypt the vault or prevent offline master-password guessing.
- Local login delay is a deterrent. A person with file access can potentially remove the delay state.
- Password strength feedback is a local estimate, not a guarantee.
- Duplicate detection compares exact password values inside the unlocked vault.
- This application has not undergone an independent security audit.
- Do not use it as the only copy of critical credentials. Keep a separate secure backup.
- Do not open the same vault simultaneously on multiple devices or through cloud-synced copies.
