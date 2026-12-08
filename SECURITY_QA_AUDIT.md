# Personal Vault — Security & QA Baseline Audit

**Repository:** `vryburanfh-prog/VRY-VP`  
**Baseline branch:** `main`  
**Baseline commit:** `4428a774d8d9251af5b7fabf2a6c41162913d9c7`  
**Audit branch:** `security/phase-1-hardening-baseline`  
**Reviewed:** 2026-12-08  
**Scope:** Static review of `vault.py`, `requirements.txt`, and `README.txt`.

> This document began as a source review of the original `main` baseline. The statement that no tests or CI existed refers only to that historical baseline. Subsequent branch remediation, automated tests, and current verification checkpoints are recorded below. This remains a remediation register, not a completed penetration test, independent cryptographic audit, or formal QA certification.

## 1. Baseline inventory

The repository currently contains:
- `vault.py` — combined PySide6 UI, authentication, encryption, storage, backup, and recovery implementation.
- `requirements.txt` — four direct dependencies with minimum-version constraints.
- `README.txt` — v0.4 feature, upgrade, backup, and limitation notes.
- `PersonalVault.ico` — application icon.

No automated test files, CI workflow, dependency lock file, or `.gitignore` were present in the inspected main-branch tree. The repository is public. The only listed branch at baseline was `main`, and it was not protected. There were no open pull requests at the time of review.

## 2. Findings and required remediation

### PV-SEC-001 — TOTP is not an independent factor for offline vault protection
**Severity:** High  
**Evidence:** The TOTP secret is stored in `payload["totp_secret"]`; login first decrypts the vault using the master password and then verifies the TOTP secret from that decrypted payload. README already documents that TOTP does not independently encrypt the vault or prevent offline master-password guessing.  
**Impact:** An attacker who obtains the vault and successfully guesses/cracks the master password can also recover the TOTP seed.  
**Action:** Define the threat model and choose an explicit design: (a) honest single-factor encrypted vault with TOTP as an online/local UI gate, accurately described; or (b) independently protected second-factor/key-unwrapping design with recovery codes and tested portability. Do not market the current design as independent MFA protecting data at rest.  
**Acceptance:** Security design documented; tests cover missing, invalid, expired, replayed, and recovery cases; UI and README accurately state the assurance.

### PV-SEC-002 — Incomplete-file setup path can overwrite surviving vault/configuration
**Severity:** Critical (potential data loss)  
**Evidence:** Startup enters setup when either `CONFIG_FILE` or `VAULT_FILE` is absent. Setup then writes both files unconditionally.  
**Impact:** If one file is missing while the other still contains a valid existing vault/configuration, the setup flow can replace the surviving file and strand or destroy access to existing data.  
**Action:** Distinguish first-time setup (both absent) from inconsistent state (exactly one absent). In inconsistent state, fail closed and offer recovery/restore; never silently initialize over existing data. Add explicit confirmation and preserve a pre-change copy.  
**Acceptance:** Tests prove all four file-existence combinations; when exactly one file exists, neither existing file is overwritten and recovery instructions are shown.

### PV-SEC-003 — Save failure is silently ignored during close
**Severity:** High  
**Evidence:** `VaultWindow.closeEvent()` catches every exception from `self.save()` and discards it, then closes the window.  
**Impact:** User can believe changes were saved when the disk write or backup step failed.  
**Action:** Make close/lock save transactional and visible. If save fails, keep the vault open and let the user retry or explicitly exit without saving. Do not silently suppress the error.  
**Acceptance:** Fault-injection tests for backup failure, disk-full/write failure, permission denial, and replace failure verify the window does not report a successful save or close silently.

### PV-SEC-004 — Authentication throttling state is locally editable and reset on read errors
**Severity:** High  
**Evidence:** `read_attempt_state()` returns zero failures for any read/parse/conversion exception. State is stored in a plaintext JSON file beside the vault.  
**Impact:** A local attacker can delete or corrupt the state file to reset delays. This does not stop offline password guessing against a copied vault.  
**Action:** Treat local delay as a limited deterrent only. Fail safely on malformed state, validate bounds, use platform protections where appropriate, and document that copied-vault offline attacks are governed primarily by KDF cost and password entropy. Avoid claims that local lockout prevents offline attacks.  
**Acceptance:** Malformed, truncated, missing, tampered, and out-of-range state tests; accurate threat-model documentation.

### PV-SEC-005 — Multiple instances can concurrently overwrite the same vault
**Severity:** High  
**Evidence:** No process-level or OS-level vault lock is visible around read/modify/write operations.  
**Impact:** Two open instances can each save a stale in-memory payload, causing silent loss of the other instance's updates.  
**Action:** Add an exclusive per-vault process lock with clear UX when already open; consider stale-lock recovery that does not permit unsafe concurrent access.  
**Acceptance:** Two-process integration test proves second instance cannot modify the same vault while the first holds the lock; crash/stale-lock recovery is tested.

### PV-SEC-006 — Restore validation is too shallow
**Severity:** High  
**Evidence:** Restore validates that the decrypted root is a dict and `entries` is a list, but does not validate each entry's fields/types, required TOTP field, supported schema version, size limits, or field lengths. Login decryption also assumes expected payload fields exist.  
**Impact:** Authenticated malformed or legacy data can cause runtime errors, inconsistent UI state, or resource exhaustion.  
**Action:** Add explicit versioned schema validation for the complete payload and each entry; impose defensible file, entry-count, and field-size limits; reject unknown schema versions without modifying the active vault.  
**Acceptance:** Valid/invalid schema fixtures, oversized payloads, missing fields, wrong types, unknown versions, and corrupted records are tested.

### PV-SEC-007 — Idle-lock coverage may miss activity in child dialogs and other app windows
**Severity:** Medium  
**Evidence:** Activity is detected by overriding the main window's `event()` for mouse and key events. Child dialogs and application-wide events are not explicitly monitored.  
**Impact:** The advertised five-minute inactivity lock may not reflect all user activity, or may lock while a user is active in a child dialog.  
**Action:** Implement a tested application-wide activity monitor and define which events reset the timer. Ensure dialogs and clipboard operations follow the same session policy.  
**Acceptance:** GUI tests exercise main window, child dialogs, keyboard, mouse, and idle timeout boundary conditions.

### PV-SEC-008 — Clipboard timeout clears whatever happens to be in the clipboard
**Severity:** Medium  
**Evidence:** Timer callback unconditionally calls `QApplication.clipboard().clear()` after 30 seconds.  
**Impact:** If the user copies different content after copying a vault secret, the timer can erase the unrelated newer clipboard content.  
**Action:** Clear only if clipboard content still matches the exact value copied by the application; account for clipboard ownership/platform behavior.  
**Acceptance:** Test replacing clipboard contents before timeout and verify unrelated content is not cleared.

### PV-SEC-009 — Application data is stored beside the executable
**Severity:** Medium  
**Evidence:** `APP_HOME` is the executable directory when frozen, and `DATA_DIR` is created under it.  
**Impact:** Locations such as Program Files may be non-writable for standard users; portable folders may have inappropriate ACLs or be on removable/shared media.  
**Action:** Separate application binaries from user-selected portable data location. Provide a deliberate portable mode and a safer per-user data mode; document removable-media and shared-PC risks. Check permissions before setup and writes.  
**Acceptance:** Standard-user tests in writable and non-writable directories; portable-folder relocation and removable-drive tests.

### PV-SEC-010 — Secrets remain in long-lived Python/UI objects
**Severity:** Medium  
**Evidence:** Master password is retained as a Python string in the login dialog/window; decrypted entries and passwords remain in payload/UI dialog objects; closing sets only `self.master_password = None`.  
**Impact:** Secret lifetime in process memory is longer than necessary. Python immutable strings and Qt buffers cannot be reliably zeroized by simply assigning None.  
**Action:** Minimize copies and lifetime, clear UI fields and references on lock, avoid secret-bearing logs/crash reports, and document residual process-memory limitations. Consider a carefully reviewed secure-memory approach only if practical for the supported platforms.  
**Acceptance:** Code review and tests verify UI fields are cleared and session references released on lock; documentation does not promise guaranteed memory erasure.

### PV-SEC-011 — Dependencies are not reproducibly pinned or scanned
**Severity:** Medium  
**Evidence:** `requirements.txt` uses open-ended minimum versions for PySide6, cryptography, argon2-cffi, and pyotp.  
**Impact:** A future install can resolve to materially different versions, reducing reproducibility and potentially introducing incompatible or vulnerable dependencies.  
**Action:** Establish tested version constraints/lock file with hashes where practical; add pip-audit and build/test CI. Update dependencies through reviewed changes.  
**Acceptance:** Reproducible clean-environment install; CI dependency audit; documented update process.

### PV-SEC-012 — No automated test/CI safety net is present in baseline
**Severity:** High (release assurance gap)  
**Evidence:** Inspected repository tree contains no tests or GitHub Actions workflows.  
**Impact:** Regressions in encryption, restore, migration, authentication, and GUI workflows are not automatically detected.  
**Action:** Add pytest suite, cryptographic/storage unit tests, fault-injection tests, Qt GUI tests, static analysis, dependency audit, and Windows packaging smoke test.  
**Acceptance:** Required checks run on pull requests and pass before release.

### PV-SEC-013 — Public repository and source-disclosure hygiene
**Severity:** Medium (review required)  
**Evidence:** Repository visibility is public. No `.gitignore` was present in the baseline tree.  
**Impact:** Future accidental commits of vault data, backups, local configuration, build artifacts, virtual environments, or secrets could expose sensitive information. Public source itself is not automatically a vulnerability, but accidental data publication is.  
**Action:** Add strict ignore rules for `Vault Data/`, `*.pvlt`, backup files, local configs, virtual environments, build/dist output, and secret files. Scan current and historical Git content for accidental sensitive material before any visibility decision.  
**Acceptance:** Ignore-rule tests/manual verification and repository history scan; no actual vault data or secrets committed.

## 3. QA test matrix

Required suites:
1. **Cryptography:** PVLT2/PVLT3 round trips, wrong password, tampered ciphertext/AAD, malformed headers, nonce/salt lengths, corrupted/truncated blobs.
2. **Initialization/migration:** both files absent, vault only, config only, both present, PVLT2 migration success/failure, interrupted migration.
3. **Storage:** atomic-write failures, disk full, permissions, interrupted writes, concurrent processes, stale locks.
4. **Authentication:** correct/incorrect factors, TOTP expiry/window, replay, lockout state corruption, reset/tamper, recovery.
5. **Data model:** valid and invalid payloads, invalid entries, unexpected types, oversized fields/files, schema migration.
6. **Backup/restore:** automatic/manual backups, retention, same-vault restore, wrong-vault restore, tampering, corrupt backups, restore interrupted at each stage.
7. **GUI/session:** add/edit/delete/search/sort, idle lock, child-dialog activity, clipboard replacement, close after save failure.
8. **Packaging:** clean Windows 10/11 standard-user machine, no Python installed, writable/non-writable folder, USB relocation, antivirus false-positive review, SHA-256 verification.

## 4. Proposed CI and tooling (free/open-source)

- pytest — unit/integration tests.
- pytest-qt — Qt GUI tests.
- Hypothesis — property-based testing.
- Ruff — linting and formatting checks.
- Bandit — Python static security checks.
- pip-audit — dependency vulnerability audit.
- PyInstaller — Windows packaging.
- GitHub Actions — automated checks.

CI must never upload vault data, test credentials, TOTP seeds, or real user backups. Use synthetic test fixtures only.

## 5. Release gates

- No unresolved Critical findings.
- No unresolved High findings affecting confidentiality, integrity, or data loss.
- Cryptographic compatibility and migration tests pass.
- Backup/restore and fault-injection tests pass.
- No silent data-loss path.
- Clean Windows installation and portable-folder tests pass.
- Dependency audit and static analysis reviewed.
- Release artifact hash and recovery instructions published.

## 6. Execution order

1. PV-SEC-002 — prevent accidental overwrite during incomplete setup.
2. PV-SEC-003 — prevent silent save loss.
3. PV-SEC-006 — enforce complete schema validation.
4. PV-SEC-005 — prevent concurrent writers.
5. PV-SEC-001 — finalize honest MFA/key-protection threat model.
6. PV-SEC-004, 007, 008, 009, 010 — session and platform hardening.
7. PV-SEC-011, 012, 013 — dependency, CI, and repository hygiene.
8. Run full QA matrix and only then proceed to UI modernization and packaging.

## 7. Baseline conclusion

The current v0.4 implementation has useful foundations (AES-GCM authenticated encryption, Argon2id, atomic replacement, encrypted backups, and explicit security limitations in README). However, the incomplete-setup overwrite path and silent save failure need immediate correction. Independent MFA claims, concurrency control, full schema validation, and automated tests must be addressed before a production release.

**Status:** Baseline review recorded. No application source code has been modified by this audit document. No tests have been executed or passed as part of this review.


## 7. Remediation progress — 2026-12-08

The following updates apply to the isolated branch `security/phase-1-hardening-baseline`. They do not alter `main`.

| Finding | Current status | Evidence / remaining gate |
|---|---|---|
| PV-SEC-002 | **Implemented; unit-tested** | Startup distinguishes new, existing, and incomplete file pairs. Incomplete pairs fail closed. Pure state tests cover all four combinations. |
| PV-SEC-003 | **Implemented; GUI close and save-integrity tests passing** | Close retries a failed save or keeps the vault open on Cancel. Save now fails closed if the active vault is missing or its before-image backup cannot be created and verified. Linux/Windows GUI and save fault-injection tests pass; remaining clean-machine disk/permission fault cases are still open. |
| PV-SEC-005 | **Implemented; integration test pending** | An exclusive cross-platform file lock is acquired for the application session. A two-process contention/crash-recovery test remains required before closure. |
| PV-SEC-006 | **Implemented; boundary tests added** | Decrypted payloads and restored backups pass the same structural and bounded-size validation. Compatibility fixtures for real legacy vault versions and malformed encrypted files remain required. |
| PV-SEC-011 | **Partially addressed** | Development test tooling now selects pytest 9.0.3 or later. Dependency audit passed on commit `2917a1cf48c5f000cef3cdb39f0dcc88edf0926f`; direct application dependency ranges are not yet fully locked. |
| PV-SEC-012 | **Automated QA and packaging pipeline passing; release QA still open** | Latest application/test commit `4f7bc1af178f752194bd5da83d79743aa9b7b861` passed 96 tests on both Linux and Windows, plus Ruff, Bandit, pip-audit, Windows onedir packaging, and single-file packaging/startup smoke tests. Clean-machine and remaining fault-condition acceptance tests are still required. |
| PV-SEC-013 | **Current historical scan passed; ongoing protection required** | Strict `.gitignore` rules exclude local vault data, secrets, environments, build output, and recovery transaction journals. Gitleaks scanned 141 commits with no detections, and a separate historical path audit found no known vault-data or credential-file paths. Repeat the scan on future history changes. |

### Current verified CI checkpoint

At commit `2917a1cf48c5f000cef3cdb39f0dcc88edf0926f`, GitHub Actions reported success for:
- Python compilation;
- pytest (including the initial payload-validation tests);
- Ruff;
- Bandit; and
- pip-audit.

This checkpoint predates the process-lock commits and the latest added boundary tests. Do not treat it as verification of those later changes. No Windows GUI, packaging, multi-process, penetration, or independent cryptographic testing has been completed.

### Remaining priority

1. Verify CI on the latest branch head, including the new process-lock dependency and payload boundary tests.
2. Add tests for AES-GCM round trips/tampering and PVLT2/PVLT3 compatibility.
3. Add atomic-write and backup/restore fault-injection tests.
4. Prove process-lock contention across two processes and verify safe release after normal exit/crash.
5. Address clipboard ownership, application-wide idle monitoring, malformed login-throttle state, and portable/per-user data-directory modes.
6. Decide and document the actual TOTP assurance model; current TOTP secret remains inside the encrypted payload and is not an independent factor against offline vault cracking.


## 8. Additional remediation progress — cryptography and storage

- Extracted the encryption/decryption and KDF routines into `vault_crypto.py`, which allows them to be tested without importing or launching the PySide6 interface.
- New encryption writes validate the payload and enforce the maximum serialized payload size before encryption.
- Added tests for PVLT3 round-trip, wrong-password authentication failure, ciphertext tampering, header tampering, truncated/unknown formats, PVLT2 legacy decryption, invalid payload rejection, invalid salt, and unsupported KDF version.
- The cryptographic test suite and the full CI workflow passed at commit `c19d8e732c0e7f60b326cf1ed7d4cb59e7d8e692`. This is a verified checkpoint before subsequent storage and clipboard changes.
- Extracted atomic file replacement into `vault_storage.py`. Added fault-injection tests for replace failure and fsync failure; these assert that the previous vault file remains intact and temporary files are cleaned up.
- Clipboard timeout now compares current clipboard text with the exact value last copied by the vault and clears only when unchanged. Pure helper tests cover changed, empty, matching, and absent expected values.
- CI on the latest storage/clipboard commits is pending. Earlier intermediate runs failed on Ruff unused-import findings introduced during module extraction; the obsolete imports have since been removed. Do not treat the pending commits as verified until their own workflow passes.

### Remaining cryptographic/storage limitations

- The KDF is tested through the cryptographic module's interfaces, but routine CI tests monkeypatch key derivation to a fixed test key to avoid repeatedly allocating 128 MiB. A separate controlled KDF parameter/performance test is still needed.
- PVLT2 compatibility is covered by a constructed legacy-format fixture; a real anonymized v0.4 vault fixture should be tested before release.
- Atomic-write tests cover fsync and replace failures, but do not simulate physical power loss, filesystem corruption, or every Windows file-sharing/permission behavior.
- No independent cryptographic review or penetration test has been performed.


### Latest verified CI checkpoint — 2026-12-08

At commit `358084457761bff5d28e9a8ae656f0ec8d6f4b8d`, workflow run `47962244740` completed successfully:
- Python compilation: passed.
- pytest: **30 passed**.
- Ruff: passed.
- Bandit: passed.
- pip-audit: passed.

This run includes the extracted cryptographic module and the atomic-storage module/tests. It predates only the documentation update in this section; the subsequent clipboard changes have their own workflow runs and must be checked separately before calling them verified.


## 9. Login-throttle and clipboard remediation

- PV-SEC-004: persisted login-attempt state now has strict type/range/finite-number validation. A malformed existing state no longer silently resets to zero failures; it triggers a bounded 15-minute delay and attempts to persist a normalized lockout record. A genuinely absent file still represents first use, so this remains a local deterrent and can still be bypassed by deleting the file. It does not protect against offline password guessing.
- Added tests for non-object state, booleans, negative/float failure counts, NaN/infinite/negative timestamps, excessive future timestamps, and valid state.
- PV-SEC-008: the clipboard timeout now clears content only if it still matches the exact value copied by the vault. The helper tests cover matching and changed clipboard content. This is a best-effort text comparison; clipboard ownership semantics differ by platform.
- The clipboard change and audit update passed CI at commit `1b6409e552af0c2769028ee2ded97f3192af21e1`. The login-throttle validation and tests are newer and their own CI result is pending.


## 10. Backup/restore and KDF QA expansion — 2026-12-08

The following changes have been added to the isolated hardening branch. Their new CI run is required before they are considered verified:

- Extracted encrypted backup creation and retention into the testable `vault_storage.create_encrypted_backup()` helper. The application delegates its automatic and manual backup path to this helper.
- Added tests for byte-for-byte encrypted backup copying, retention pruning, missing source handling, and invalid retention limits.
- Backup-retention cleanup failures are now logged rather than silently swallowed. A successfully written backup remains usable even if an older backup cannot be pruned.
- Added tests that assert the version-specific Argon2id memory, time, parallelism, and output-length parameters for PVLT2 and PVLT3, plus rejection of invalid password inputs. These tests inspect the configured parameters without allocating 64/128 MiB in normal CI.
- Expanded compile, Ruff, and Bandit targets to include `vault_crypto.py` and `vault_storage.py`, which were previously exercised indirectly by pytest but not explicitly listed in all static-analysis commands.

### Outstanding restore assurance

- The restore workflow decrypts and validates the selected backup before confirmation and atomically replaces the active encrypted file only after confirmation. The current tests cover the validation and atomic-write primitives separately; a full Qt-level restore fault-injection test remains outstanding.
- The app still reads the user-selected backup into memory before the decryptor enforces the maximum file size. A pre-read file-size check should be added before release.
- The backup retention policy is best-effort if Windows or another process prevents deletion of an old backup; the condition is logged and does not invalidate the newly created backup.
- No real anonymized legacy-v0.4 backup fixture has been supplied or tested.


### Bounded file-read hardening — added after the initial Section 10 entry

- Added a bounded file-read helper that checks file size before allocating its contents and checks the resulting byte length again after reading to reduce race-window exposure.
- The active vault login path, selected-backup restore path, and PVLT2 pre-upgrade backup path now use the bounded reader.
- Encrypted backup creation now applies the same file-size ceiling when copying the active vault.
- The decryptor independently rejects encrypted input above the supported file-size ceiling before deriving a key.
- Added tests for pre-read rejection, exact-limit reads, invalid limits, and oversized encrypted input being rejected before Argon2id key derivation.
- These additions are awaiting the latest GitHub Actions run. They do not replace Windows-specific file-system testing.


## 11. Verified expanded QA checkpoint — 2026-12-08

At commit `8c6528e6bde4ea93120fb9c177acb4d5bd890bf0`, GitHub Actions run `47963755996` completed successfully:

- Python compilation: passed.
- pytest: **61 passed** (including offscreen Qt tests for clipboard handling at session close).
- Ruff: passed.
- Bandit: passed.
- pip-audit: passed; no known dependency vulnerabilities were reported.

This checkpoint includes the backup-retention helper/tests, Argon2id parameter tests, bounded vault/backup file reads, and session-close clipboard tests. The subsequent Bandit-suppression comment cleanup and this audit-document update are documentation/false-positive hygiene changes; their own latest CI run must still be checked.

### Remaining release blockers and external validation

1. **PV-SEC-001:** TOTP is not an independent second factor against offline vault cracking because its secret remains inside the encrypted payload. README correctly discloses this. A redesigned factor model requires a deliberate compatibility/recovery plan.
2. **PV-SEC-009:** data remains stored beside the executable. A deliberate portable/per-user data-location model, permission checks, and Windows standard-user testing are still required.
3. **PV-SEC-010:** Python/Qt cannot guarantee memory zeroization. Secret lifetime reduction is partial; a realistic limitation statement remains mandatory.
4. **PV-SEC-013:** the working tree has ignore rules, but a complete Git history scan for accidentally committed credentials or vault data has not been completed.
5. Full Qt restore workflow fault-injection, real anonymized legacy-v0.4 fixture verification, KDF performance testing, Windows 10/11 clean-machine testing, and PyInstaller artifact smoke tests remain outstanding.

**Release status:** not ready for production distribution. The passing Linux CI suite is a meaningful automated baseline, not a substitute for Windows platform QA, independent cryptographic review, or testing with a real legacy fixture.


## 12. Save-failure and process-exit fault tests — 2026-12-08

At commit `4ce22eaaf068d4fd4f6b6c3ea3e9a27e1471f0e0`, GitHub Actions run `47964103461` completed successfully:

- pytest: **64 passed**.
- Python compilation, Ruff, Bandit, and pip-audit: passed.
- pip-audit reported no known dependency vulnerabilities.

The three additional fault tests verify:
- Canceling after a simulated save failure keeps the vault window open and retains the session master-password reference.
- Retrying after a transient save failure attempts the save again and closes only after success.
- A process that exits without explicitly releasing its file lock does not leave the OS-level lock permanently held.

### CI supply-chain hygiene

The QA workflow now pins its GitHub-maintained checkout and Python setup actions to verified immutable commit SHAs rather than mutable version tags. The selected releases use the Node 24 runtime, removing the previous Node 20 deprecation warning from the workflow.

### Desktop delivery planning

Added `DESKTOP_RELEASE_ROADMAP.md`, defining the staged path to a standalone Windows portable ZIP: security gates, portable/per-user data separation, Windows onedir packaging, clean-machine and relocation QA, checksums, documentation, and maintenance. It explicitly keeps release distribution blocked until the required security and Windows QA gates pass.

The latest documentation-only update is subject to its own CI run. The 64-test checkpoint above is the last completed code-and-workflow verification at the time this section was written.


## 13. Portable/per-user data path foundation — 2026-12-08

- Added a pure data-directory resolver with precedence for explicit portable mode, an existing legacy beside-application data folder, and per-user Local AppData for new frozen installations.
- Existing v0.4 folders remain in place and continue to be selected; no automatic move or destructive migration occurs.
- A `portable.flag` marker beside the executable explicitly selects the portable `Vault Data` folder.
- New frozen installations without a legacy folder or marker select `%LOCALAPPDATA%\PersonalVault`.
- Startup now reports directory creation or lock-access failures rather than failing without a useful message.
- Added path-precedence unit tests and included the new module in compile, Ruff, and Bandit workflow commands.
- Updated the README and desktop release roadmap with the two modes and current migration limitations.

**Not yet verified:** the path resolver's latest CI run is pending. Windows-specific path semantics, Program Files permissions, standard-user behavior, migration/rollback, and moving a portable folder to a second PC remain external QA gates.


### Verified portable/per-user path resolver checkpoint

At commit `310cf23bc0f17432b01a0aac201f653f9b94bf27`, workflow run `47964372406` completed successfully:

- pytest: **69 passed**.
- Python compilation, Ruff, Bandit, and pip-audit: passed.
- No known dependency vulnerabilities were reported.

The new path resolver tests are included in this count. This verifies the pure path-selection rules in Linux CI; it does not yet prove Windows ACL behavior, standard-user access, legacy migration, or cross-PC relocation.


## 14. Current branch-head QA and remaining release blockers — 2026-12-08

The current branch head is `5d9f8b88916ceba102b98fc0bc30c936e92407b3`. Workflow run [48015389198](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48015389198) completed successfully across all four jobs:

- Linux QA: 92 pytest tests passed; Ruff, Bandit, and pip-audit passed.
- Native Windows QA: 92 pytest tests passed; Ruff, Bandit, and pip-audit passed.
- Windows onedir package and startup smoke test passed; portable ZIP and checksum manifest were created and uploaded.
- Windows single-file package and startup/data-folder smoke test passed; executable and checksum manifest were uploaded.

Bandit logged B105 warnings for the literal string `password` in the field-limit dictionary. The source line is intentionally annotated `# nosec B105`; the warning did not fail the scan. This should not be represented as a clean warning-free Bandit log.

The latest artifacts are available from the [workflow run](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48015389198):

- Single-file executable SHA-256 from the Windows job log: `597bebb9afa81faf5dff6ee37ef901bbc0a4c0c6a78599fe1b5d369d0e5949cd`.
- Portable ZIP SHA-256 from the Windows job log: `54e0f8b112b2af77dd800ef364144376a082be8bb3cd225948b491c763dbd930`.

These checksums have not yet been independently recomputed from downloaded artifacts. User-reported recovery, backup/restore, and relocation checks are recorded in the roadmap; they are not independent observation of a clean Windows machine.

### Open release gates

1. Full Git-history scan for accidentally committed credentials, recovery keys, encrypted vaults, backups, and other sensitive data. The repository ignore rules reduce future accidental additions but do not inspect prior commits. The GitHub connector does not expose GitHub's secret-scanning alert endpoints, and no complete historical scan has been performed.
2. A real anonymized v0.4 PVLT2/PVLT3 fixture. Current tests construct a PVLT2-format fixture using the documented format constants and verify decryption, but do not prove compatibility with an actual historical v0.4-generated file. Do not upload a real sensitive vault; use a synthetic vault created by the legacy v0.4 application or a safely anonymized fixture.
3. Clean Windows 10/11 x64 first-run, create/unlock, CRUD/search/sort, and no-Python validation on a machine separate from the build runner.
4. Remaining Windows fault-condition checks: clipboard/idle-lock behavior, real application process-lock contention, read-only and permission-denied locations, disk-full/interrupted writes, corrupt/wrong-password backup handling, and log/secret-disclosure review.
5. Download the current run's artifacts and independently recompute both SHA-256 values before any production distribution.

**Current decision: not approved for public production distribution.** CI and package smoke tests are green, but the open gates above remain material. No merge to `main` or public release is authorized by this checkpoint.


## 15. Save-integrity remediation and full-history scan — 2026-12-08

### PV-SEC-003 save-path extension

A further save-path gap was found during review: `VaultWindow.save()` previously ignored a `None` return from the encrypted-backup helper and could continue writing the live vault without a verified before-image. The save path now:

- Refuses to recreate an unexpectedly missing active vault file.
- Reads and retains the active vault's bounded before-image.
- Requires the safety-backup helper to return a path.
- Verifies the backup bytes exactly match the active vault before-image.
- Rechecks that the active vault has not changed during backup creation before replacing it.
- Performs no encryption/replacement write if any check fails.

Four new regression tests cover unavailable backup, missing active vault, mismatched backup, and successful save after verified backup.

At application/test commit `4f7bc1af178f752194bd5da83d79743aa9b7b861`, workflow run [48017867376](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48017867376) passed:

- Linux: **96 pytest tests passed**.
- Windows: **96 pytest tests passed**.
- Ruff, Bandit, and pip-audit passed on both platforms.
- Windows onedir and single-file packaging, startup smoke tests, and artifact uploads passed.

### Historical repository scan

Workflow run [48017867115](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48017867115) completed successfully. It scanned **141 commits** across fetched Git refs with Gitleaks 8.24.3 and reported no detected secrets. The additional filename scan found no known vault-data or credential-file paths in history. The workflow uses a SHA-pinned Gitleaks v3.0.0 action and scans all history with `--log-opts="--all"`. This does not replace future scans or prove the absence of every conceivable secret or binary-data pattern.

### Current artifact checkpoint

From run [48017867376](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48017867376):

- Single-file EXE artifact ID `16148501314`; SHA-256 `20d5c75d471f8088e38329765ff5dcb87813301406fd69f2b6e88cb65742334c`.
- Portable ZIP artifact ID `16148296805`; SHA-256 `dfbade834bbbe0e2931b6b16089052cdebebf9b66c2dea303132dae2f29ed1bb`.

Both artifacts expire 2027-01-07. Hashes are copied from CI logs and still require independent local recomputation after download. The current `main` branch remains at baseline commit `4428a774d8d9251af5b7fabf2a6c41162913d9c7`; no merge has occurred.

**Release status remains not approved.** Real legacy-v0.4 fixture verification, clean Windows 10/11 no-Python first-run QA, remaining Windows permission/fault-condition tests, and independent artifact checksum verification remain open.


## 16. Latest branch-head verification and merge-candidate checkpoint — 2026-12-08

The current security branch head is `41ac57e9900486a427e976169cfcb938facd3906`; `main` remains at `4428a774d8d9251af5b7fabf2a6c41162913d9c7`. The branch is 147 commits ahead and zero behind. No merge has occurred.

Workflow [48019006045](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48019006045) completed all four jobs successfully on the current branch head:

- Linux QA: **100 pytest tests passed**.
- Native Windows QA: **100 pytest tests passed**.
- Ruff and Bandit completed successfully on both platforms. Bandit emitted expected B105 `nosec` annotation warnings for field-name literals; do not describe the logs as warning-free.
- pip-audit: no known vulnerabilities found on either platform.
- Windows portable onedir package: build and startup smoke test passed; portable ZIP and checksum manifest uploaded.
- Windows single-file package: build and startup/portable-data-folder smoke test passed; executable and checksum manifest uploaded.

Full-history Gitleaks scan [48019005444](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48019005444) also passed on this commit.

Latest artifacts (expire 2027-01-07):

- Single-file artifact ID `16149980029`; executable SHA-256 from the packaging log: `845dbd16863f1e5a00eb6d4672aa8fe17a710b6a210a5e0baa868d1693159757`.
- Portable ZIP artifact ID `16148728135`; ZIP SHA-256 from the packaging log: `1ad99467433574aa7b11f86401613f506ac1101a8c77d4c5b2c87f0e8c702b7d`.

These hashes have not been independently recomputed after downloading the artifacts. The Windows smoke tests ran on GitHub-hosted build runners; they do not replace clean Windows 10/11 first-run testing on a separate machine. The user-reported recovery, backup/restore, and relocation confirmations remain recorded as user-reported manual evidence.

### Remaining acceptance limitations before public distribution

1. Real anonymized legacy v0.4 PVLT2/PVLT3 fixture verification; the test fixture currently exercises the legacy KDF but is constructed, not an actual historical vault.
2. Clean Windows 10/11 x64 first-run, no-Python, create/unlock, and core CRUD testing on a separate machine.
3. Remaining permission/fault-condition and GUI behavior checks: clipboard/idle-lock, process-lock contention, read-only/permission-denied, disk-full/interrupted writes, corrupt/wrong-password backup handling, and log/secret-disclosure review.
4. Independent checksum recomputation from downloaded release artifacts.
5. Final release guide, versioned release notes, and explicit acceptance of the documented security limitations.

**Merge recommendation:** open a reviewable pull request from the security branch to `main`, but do not merge or publish a production release until the acceptance items above are either completed or explicitly accepted by the owner. The current CI results establish a strong tested merge candidate, not formal production certification.

### Independent artifact checksum verification addendum — 2026-12-08

Both artifacts from workflow [48019006045](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48019006045) were downloaded and inspected. The EXE extracted from artifact 16149980029 hashed to 845dbd16863f1e5a00eb6d4672aa8fe17a710b6a210a5e0baa868d1693159757, exactly matching the included SHA256SUMS.txt. The portable package ZIP extracted from artifact 16148728135 hashed to 1ad99467433574aa7b11f86401613f506ac1101a8c77d4c5b2c87f0e8c702b7d, exactly matching its included manifest. The single-file artifact ZIP contained only the EXE and manifest; the portable artifact ZIP contained the portable package ZIP and manifest.

**Result:** independent checksum verification is complete for these exact artifacts. This does not certify clean-machine compatibility or close the remaining Windows acceptance tests.
