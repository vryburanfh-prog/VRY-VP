PERSONAL VAULT v0.4 — WINDOWS PORTABLE APPLICATION

SINGLE-FILE WINDOWS BUILD (when available)
- The single-file build is distributed as one PersonalVault.exe. Python and application runtime dependencies are bundled inside it; no _internal folder or separate portable.flag is required.
- Place the EXE in a normal writable folder or on a writable USB drive, not under Program Files.
- The embedded portable marker makes the application create/use a separate "Vault Data" folder beside the EXE. The data folder is separate so replacing the EXE does not replace the encrypted vault.
- The first launch asks you to create a vault and configure an authenticator app. PyInstaller one-file applications unpack temporary runtime components into a Windows temporary directory at launch; this is normal.
- The EXE contains no vault, account records, passwords, TOTP secrets, or user backups.

FOLDER-BASED FALLBACK BUILD
- A separate ZIP/on-directory build may be supplied for troubleshooting or compatibility. Extract the entire ZIP and keep PersonalVault.exe, the supporting _internal folder, portable.flag, and README.txt together.
- Double-click PersonalVault.exe to start.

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
5. Open the extracted folder and run PersonalVault.exe. The ZIP is self-contained; Python is not required.
6. If this is an existing vault, verify your accounts before deleting or archiving the original data folder.

The downloadable portable package is built by the repository's Windows packaging workflow. Building from source is a developer task and is documented in DESKTOP_RELEASE_ROADMAP.md.


Data location modes
- A normal frozen/installed build without a portable marker uses the current Windows user's Local AppData folder: "%LOCALAPPDATA%\\PersonalVault".
- The single-file portable build embeds its portable marker inside the executable and uses a "Vault Data" folder beside the EXE. No external marker file is needed.
- The folder-based portable build uses an external "portable.flag" beside the EXE. Keep the EXE, marker, and "Vault Data" folder together when moving that package to another PC.
- The application and vault data folder must be writable. Do not place a portable data folder in a protected or read-only location such as "Program Files".
- The encrypted vault is not tied to a specific Windows account or PC. Keep a separate encrypted backup before moving data.
- If an existing data folder is missing either "vault_config.json" or "vault.pvlt", the app stops and requests recovery rather than initializing over the remaining file.

Recovery key and forgotten-password recovery
- New vault setup creates a separate encrypted recovery envelope named vault.recovery inside the protected Vault Data folder.
- The app displays a randomly generated recovery key once during setup. Store it offline, separately from the PC and the Vault Data folder.
- If you forget the master password, choose “Forgot master password? Recover with key” on the login screen, enter the recovery key, and set a new master password.
- Your authenticator app is still required for normal sign-in after recovery.
- A successful password reset re-encrypts the vault and rotates the recovery key. Store the newly displayed key; the previous key will no longer work.
- While the vault is unlocked, use “Regenerate recovery key” if you need to replace a lost or damaged recovery envelope. This invalidates the previous key and displays a new one.
- If both the master password and recovery key are lost, the encrypted vault cannot be recovered. The recovery envelope is not a cloud account reset service.
- Never commit, email, or store the recovery key with the vault. Anyone possessing it can recover the current master password.
- Older vaults receive a recovery envelope after the first successful login; the app then displays the key.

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
