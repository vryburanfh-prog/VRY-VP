# Personal Vault — Standalone Portable Desktop Release Roadmap

**Target:** a self-contained Windows desktop application that can run without a separately installed Python environment and can be carried to another compatible PC with its encrypted vault data.

**Cost constraint:** use free GitHub Actions, PyInstaller, Python, and open-source QA tools. Code signing and paid distribution services are optional, not release prerequisites.

## Release principles

1. The encrypted vault file remains portable: encryption must continue to depend on the user's master password and versioned KDF parameters, not a machine-bound Windows key.
2. Application binaries and vault data must be separate concepts. Never write user data into a protected installation directory such as `Program Files`.
3. Portable mode must be explicit and documented. A user must understand that anyone with access to the portable folder can copy or delete the encrypted vault and backups.
4. Do not silently migrate, overwrite, or reset existing data. Every data-location migration must be backed up, verified, and reversible.
5. Keep a folder-based package as a diagnostic fallback. A single-file EXE may be built and smoke-tested in CI, but neither package is a production release until clean-machine and portability QA pass.
6. No production release until the security and QA release gates in `SECURITY_QA_AUDIT.md` are satisfied.

## Phase 0 — Finish security and data-integrity gates

**Status: in progress**

- Close remaining High/Critical findings or explicitly accept documented limitations.
- Complete save/close, backup/restore, lock contention, and interrupted-write fault tests.
- Implement and test offline master-password recovery with a separately stored high-entropy recovery key; verify recovery-key rotation and vault preservation.
- Test a real anonymized v0.4 PVLT2/PVLT3 vault fixture without changing the original.
- Validate the TOTP assurance model and avoid claiming independent MFA while the TOTP secret is stored inside the encrypted payload.
- Complete a Git-history scan for accidentally committed vault files, credentials, or secrets. **Completed on 2026-12-08:** Gitleaks scanned 141 commits with no detections, and the historical sensitive-file-path check found no known vault-data or credential-file paths.
- Keep dependency and GitHub Actions audits green.

**Exit gate:** no unresolved Critical or High data-loss/confidentiality issue; all automated security checks pass.

## Phase 1 — Separate application and data locations

**Status: in progress — resolver implemented; platform and migration QA pending**

Implement two deliberate modes:

### Portable mode
- Application folder contains the executable and supporting runtime files.
- A clearly identified `Vault Data` folder is stored beside the application package, not mixed into the executable's internal runtime directory.
- Moving the entire portable folder to another compatible Windows PC preserves access, provided the user has the master password and the same supported vault format.
- The application checks that the folder is writable before setup or save operations.

### Per-user mode
- Store data under the current Windows user's local application-data directory, for example `%LOCALAPPDATA%\PersonalVault\`.
- Keep the application binaries in a normal install location while ensuring the data directory is writable by the standard user.
- Provide a documented export/import operation between per-user and portable folders.

### Migration safeguards
- On first launch after an upgrade, detect the old beside-executable `Vault Data` folder.
- Offer a controlled copy/migration, never an automatic destructive move.
- Verify copied vault and backup bytes before marking migration complete.
- Keep the original folder until the user has opened the migrated vault successfully and confirmed the accounts are present.
- Continue using the cross-process lock per data directory.

**Exit gate:** tests cover first launch, existing v0.4 data, missing config/vault pair, read-only install directory, portable-folder relocation, and migration rollback.


### Initial implementation checkpoint

- Added `vault_paths.py` and unit tests for path-selection precedence.
- Existing beside-application `Vault Data` folders are preserved to avoid silently abandoning v0.4 data.
- A new frozen/EXE installation defaults to `%LOCALAPPDATA%\\PersonalVault` unless `portable.flag` exists beside the EXE.
- An explicit `portable.flag` selects the beside-application `Vault Data` folder.
- Startup now displays a clear error if the selected data directory cannot be created or locked.
- The resolver and path-precedence tests passed in Linux CI (69-test suite at commit `310cf23`). This is not yet a complete migration feature: no automatic move/copy of legacy data is performed. Windows path, permission, and actual portable-relocation tests remain required.

## Phase 2 — Windows build and packaging pipeline

**Status: CI packaging pipeline complete and re-verified at current branch head; clean-machine validation remains in Phase 3**

- Add a dedicated Windows GitHub Actions workflow using a supported Windows runner and a pinned Python version.
- Install the exact tested application dependencies.
- Run pytest, Ruff, Bandit, and pip-audit on Windows.
- Keep the tested PyInstaller **onedir** package as a diagnostic fallback, and add a **onefile** build for the requested one-EXE distribution. The onefile EXE embeds the runtime, Qt plugins, application resources, and portable marker.
- Include the application icon, product name, version metadata, and a concise legal/readme file.
- Produce a folder ZIP fallback and a separate single-file EXE artifact. The onefile artifact may include a checksum manifest alongside the EXE in the CI artifact container, but the user-facing application itself is one EXE. Keep vault data out of both builds.
- Generate SHA-256 checksum manifests for both deliverables.
- Do not embed test passwords, TOTP secrets, sample user vaults, or production data in the artifact.

**Exit gate:** successful repeatable Windows builds; the onefile deliverable contains exactly one application EXE, neither artifact contains user data, and checksums are generated and independently verifiable.


### Initial packaging pipeline implementation

- Added `requirements-build.txt` with PyInstaller pinned to 6.22.3.
- Added a Windows packaging job that waits for native Windows QA.
- The existing job builds a PyInstaller `onedir` application, includes the README, and creates the explicit `portable.flag`.
- A second Windows job now builds a PyInstaller `onefile` executable. It embeds `portable.flag` and README resources inside the EXE; `vault.py` detects the embedded marker and stores the encrypted vault in a separate `Vault Data` folder beside the EXE.
- It checks that no user `Vault Data` directory is embedded in the build.
- It starts the packaged executable for a startup smoke-test window.
- The onedir job creates a ZIP and SHA-256 manifest. The onefile job checks that its output directory contains only `PersonalVault.exe`, starts the EXE, verifies the separate portable data folder is selected, cleans test data, and generates an EXE checksum. Both are uploaded as 30-day GitHub Actions artifacts.
- The single-file artifact and its smoke-test result were inspected and verified on 2026-12-08. See the verified checkpoint below.

### Verified Windows packaging checkpoint — 2026-12-08

GitHub Actions run [47969360612](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/47969360612), on branch `security/phase-1-hardening-baseline` at commit `5aefe40df8811ebfe62facfff5c073bfdbd72720`, completed successfully:

- Python/Linux QA: passed.
- Native Windows QA: passed.
- PyInstaller single-file package build and startup/portable-data smoke test: passed.
- PyInstaller onedir package build and startup smoke test: passed.
- Both packaging artifacts were uploaded successfully.
- The single-file artifact was downloaded and independently checked. Its ZIP contains exactly `PersonalVault.exe` and `SHA256SUMS.txt`; the executable SHA-256 matches the included manifest.
- GitHub artifact: `PersonalVault-Windows-x64-SingleFile` (artifact ID `16127208731`), available until 2027-01-07.

This verifies CI build, startup, and basic portable-data-folder selection only. It does **not** verify first-run vault creation, real authentication, CRUD operations, backup/restore, clean-machine behavior, Windows 10/11 compatibility, or relocation to another PC. Phase 3 remains mandatory before production distribution.

### Offline recovery implementation checkpoint — 2026-12-08

- Added `vault_recovery.py`, which generates a random 256-bit recovery key and an authenticated AES-GCM envelope protecting the current master password. The envelope uses a separate Argon2id-derived key and a dedicated AAD domain.
- Added login-screen recovery entry, password replacement, vault re-encryption, recovery-envelope rotation, and one-time recovery-key display/acknowledgement.
- Added regression tests for envelope round-trip, wrong keys, tampering, malformed/oversized input, and invalid password input.
- Added recovery instructions to the README and excluded `vault.recovery` from Git tracking.
- Automated CI is still running against the integrated UI. This feature is not release-cleared until the complete Windows/Linux QA passes and the actual GUI recovery journey is manually exercised. The recovery key must be stored separately; losing both credentials remains unrecoverable.

## Phase 3 — Clean-machine and portability QA

**Status: in progress — user-reported recovery, backup/restore, and portable relocation checks completed; clean-machine validation remains open**

Test on clean Windows 10/11 x64 environments with no Python installed:

- Launch, create a synthetic test vault, close, reopen, and authenticate.
- Add, edit, search, sort, and delete synthetic entries.
- Confirm clipboard clearing after timeout and when locking/closing.
- Confirm the app refuses a second simultaneous process for the same data folder.
- Test manual/automatic backup, restore, corrupt backup, wrong password, and failed restore writes.
- Test standard-user permissions, read-only locations, full disk, and interrupted writes.
- Copy the entire portable package and encrypted data folder to a different directory and a second PC; verify unlock without relying on machine-bound secrets.
- Confirm a missing file never triggers silent reinitialization.
- Confirm logs and error messages do not disclose passwords, TOTP secrets, or decrypted entry contents.

**Exit gate:** documented test evidence, no unexplained data loss, and successful portable relocation.

## Phase 4 — Release packaging and user documentation

**Status: not started**

- Publish a versioned ZIP package, not a silent auto-updater.
- Include a quick-start guide, data-location explanation, backup/recovery guide, security limitations, and upgrade instructions.
- Include SHA-256 checksums and a concise change log.
- Explain that encrypted backups on the same drive do not protect against drive loss; users need an additional offline copy.
- Explain that TOTP is currently an additional login check after decryption, not an independent cryptographic factor.
- Provide a rollback procedure that preserves the previous application and data folder.
- Keep code signing optional. Free signing is not guaranteed; never advise users to bypass Windows security warnings.

**Exit gate:** reproducible artifact, verified checksum, release notes, recovery guide, and approved release review.

## Phase 5 — Maintenance

**Status: not started**

- Run dependency audits and CI on every change.
- Review security advisories and update pinned dependencies deliberately.
- Test every supported vault format before changing KDF, encryption, or payload schema.
- Keep a documented support window for older vault formats.
- Never auto-update vault data or encryption parameters without a verified backup and an explicit migration path.

## Recommended initial distribution format

A ZIP containing an onedir application folder is the safest first milestone. It is easier to inspect, troubleshoot, and update than a one-file executable. Once the onedir package passes clean-machine and relocation tests, a one-file build can be evaluated as an optional convenience variant.

## Current release decision

**Not ready for public production distribution.** Application/test commit `4f7bc1af178f752194bd5da83d79743aa9b7b861` passed all four jobs in workflow run [48017867376](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48017867376): Linux QA (96 tests), native Windows QA (96 tests), Windows onedir packaging/startup smoke test, and Windows single-file packaging/startup/data-folder smoke test. Both artifacts were uploaded successfully. The full-history Gitleaks scan examined 141 commits and found no detected secrets; the separate historical path check found no known vault-data or credential-file paths. The user has reported successful offline recovery, encrypted backup/restore, and portable-folder relocation. Remaining release gates include verification against a real anonymized legacy v0.4 vault fixture (the current PVLT2 test is constructed), clean-machine Windows 10/11 first-run and no-Python testing, remaining Windows permission/fault-condition tests, and independent verification of the latest downloaded artifact checksums. These CI results do not constitute independent cryptographic review or formal production acceptance.


### User-reported manual QA checkpoint — 2026-12-08

The user has confirmed successful manual completion of the following release-readiness checks:

- Offline recovery using the separately stored recovery key.
- Encrypted backup creation and restore.
- Relocation of the application and separate `Vault Data` folder to another location or Windows computer, followed by successful use.

These confirmations close the corresponding user-operated recovery, backup/restore, and relocation checks in the manual QA checklist. They are recorded as user-reported test evidence; they are not equivalent to independently observed clean-machine testing or a formal QA certification. Remaining Phase 3 checks include clean Windows 10/11 first-run and no-Python validation, synthetic CRUD/search/sort testing, clipboard and idle-lock behavior, process-lock contention, permissions/read-only/full-disk/interrupted-write cases, corrupt/wrong-vault backup handling, and log/secret-disclosure review.


### Restore safety-backup regression checkpoint — 2026-12-08

At commit `090ef8616c3daab6fa278e366721048f4f17f4cf`, workflow run [48014872816](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48014872816) completed its Linux and Windows QA jobs successfully:

- Linux pytest: **92 passed**.
- Windows pytest: **92 passed**.
- Ruff, Bandit, and pip-audit: passed on both platforms.
- The new restore regression verifies that if the pre-restore safety-backup helper returns no backup, the active vault bytes and in-memory state remain unchanged and no replacement write occurs.

The Windows one-file and onedir packaging jobs were still running when this checkpoint was recorded. A subsequent documentation-only commit triggered a separate workflow, which must also complete successfully before the branch head is fully CI-verified.


### Latest restore-hardening Windows package checkpoint — 2026-12-08

Workflow run [48014872816](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48014872816), at code commit `090ef8616c3daab6fa278e366721048f4f17f4cf`, completed successfully:

- Linux QA: passed; **92 pytest tests**.
- Windows QA: passed; **92 pytest tests**.
- Ruff, Bandit, and pip-audit: passed on both QA platforms.
- Windows PyInstaller one-file build: passed; startup smoke test confirmed the portable data directory was created beside the EXE and then cleaned from the artifact output.
- Windows onedir build: passed; startup smoke test passed and the portable ZIP was created.
- Both artifacts uploaded successfully; no test vault data was retained in the package output.

Verified checksums from the Windows packaging logs:

- `PersonalVault.exe`: `e02d9e9b434c586930a5734727c3209ef213de666836638e0b17caf1fa69d9a9`
- `PersonalVault-Windows-x64-Portable.zip`: `414e8e8d1a256f92182cf806a3c56fedfa94f9860d3cc74b72592c6e3485d6fa`

Artifacts are available from the workflow run for 30 days (until 2027-01-07). This validates packaging and startup smoke tests, not a clean Windows 10/11 user-machine acceptance test. The run tested code commit `090ef861`; later commits in this branch are documentation-only, and their own workflow runs remain pending.


### Current branch-head verification — 2026-12-08

Workflow run [48015389198](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48015389198) verified branch head `5d9f8b88916ceba102b98fc0bc30c936e92407b3` with all four jobs successful:

- Linux QA: **92 passed**; Ruff, Bandit, and pip-audit passed.
- Native Windows QA: **92 passed**; Ruff, Bandit, and pip-audit passed. Bandit emitted expected B105 false-positive warnings for the literal field name `password`, which is explicitly marked `# nosec B105` in the field-size validation map; the scan completed successfully.
- Windows onedir package: build, startup smoke test, ZIP creation, SHA-256 generation, and artifact upload passed.
- Windows single-file package: build, startup/data-folder smoke test, SHA-256 generation, and artifact upload passed.

Current artifacts (available until 2027-01-07):

- [Single-file artifact](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48015389198/artifacts/16148095350), artifact ID `16148095350`; executable SHA-256: `597bebb9afa81faf5dff6ee37ef901bbc0a4c0c6a78599fe1b5d369d0e5949cd`.
- [Portable ZIP artifact](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48015389198/artifacts/16146763942), artifact ID `16146763942`; ZIP SHA-256: `54e0f8b112b2af77dd800ef364144376a082be8bb3cd225948b491c763dbd930`.

These hashes were read from the Windows packaging logs; they have not yet been independently recomputed from locally downloaded artifacts. The current artifact run is the preferred download source; the older run `48014872816` should no longer be treated as the latest package.


### Latest save-integrity, history-scan, and package checkpoint — 2026-12-08

Application/test commit `4f7bc1af178f752194bd5da83d79743aa9b7b861` passed workflow run [48017867376](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48017867376):

- Linux QA: **96 passed**.
- Native Windows QA: **96 passed**.
- Ruff, Bandit, and pip-audit passed on both platforms. Bandit emitted expected B105 warnings for the literal field name `password`, explicitly annotated `# nosec B105`; the checks completed successfully.
- Windows onedir package build, startup smoke test, portable ZIP creation, and upload passed.
- Windows single-file EXE build, startup/portable-data-folder smoke test, checksum generation, and upload passed.

The full-history scan in run [48017867115](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48017867115) examined **141 commits**, reported no detected secrets, and found no known vault-data or credential-file paths. The scan workflow is pinned to the verified Gitleaks v3.0.0 action commit and scans all fetched Git refs; it also performs a historical filename check. This is a scanner result, not a guarantee that every possible secret pattern or renamed binary has been identified.

Latest Windows artifacts (available until 2027-01-07):

- [Single-file PersonalVault.exe](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48017867376/artifacts/16148501314), artifact ID `16148501314`; EXE SHA-256: `20d5c75d471f8088e38329765ff5dcb87813301406fd69f2b6e88cb65742334c`.
- [Portable onedir ZIP](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48017867376/artifacts/16148296805), artifact ID `16148296805`; ZIP SHA-256: `dfbade834bbbe0e2931b6b16089052cdebebf9b66c2dea303132dae2f29ed1bb`.

Checksums above are from the Windows packaging logs and have not yet been independently recomputed from downloaded artifacts. The current app/test code has passed CI; a subsequent documentation-only checkpoint does not change the packaged application. Public production distribution remains blocked by the outstanding Phase 3 and legacy-format checks listed above.


### Current release-candidate checkpoint — 2026-12-08 (supersedes earlier artifact checkpoints)

Branch `security/phase-1-hardening-baseline` is at commit `41ac57e9900486a427e976169cfcb938facd3906`. Workflow [48019006045](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48019006045) completed successfully on this exact commit:

- Linux QA: **100 pytest tests passed**.
- Native Windows QA: **100 pytest tests passed**.
- Ruff and Bandit completed successfully on both platforms. Bandit reports the expected B105 `nosec` annotations for literal field-name strings; these are warnings, not a warning-free scan.
- pip-audit reported **no known vulnerabilities** on both platforms.
- Windows onedir package built and remained running through the startup smoke-test window; the portable ZIP and checksum manifest were created and uploaded.
- Windows one-file EXE built and passed startup/portable-data-folder smoke test; the output directory contained only the EXE before checksum generation, and the EXE and checksum manifest were uploaded.
- The separate full-history secret scan [48019005444](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48019005444) passed on the same commit.

Latest artifacts (available until 2027-01-07):

- [Single-file artifact](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48019006045/artifacts/16149980029), artifact ID `16149980029`; executable SHA-256: `845dbd16863f1e5a00eb6d4672aa8fe17a710b6a210a5e0baa868d1693159757`.
- [Portable ZIP artifact](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48019006045/artifacts/16148728135), artifact ID `16148728135`; ZIP SHA-256: `1ad99467433574aa7b11f86401613f506ac1101a8c77d4c5b2c87f0e8c702b7d`.

The hashes above were generated by the Windows packaging jobs and stored in each artifact's `SHA256SUMS.txt`; they have not yet been independently recomputed from downloaded artifacts. These smoke tests are not clean-machine Windows 10/11 acceptance tests.

The branch is **147 commits ahead of `main` and zero commits behind** at this checkpoint. No pull request has yet been opened. The branch remains unmerged. Phase 3 acceptance and Phase 4 release documentation/review remain open; public production distribution is still not approved. The current branch-head test and artifact results supersede earlier counts and artifact IDs recorded above.

### Independent artifact checksum verification — 2026-12-08

Downloaded both artifacts from workflow [48019006045](https://github.com/vryburanfh-prog/VRY-VP/actions/runs/48019006045) and independently recomputed the embedded deliverable hashes:

- Single-file artifact ZIP contained exactly PersonalVault.exe and SHA256SUMS.txt. The extracted EXE SHA-256 recomputed as 845dbd16863f1e5a00eb6d4672aa8fe17a710b6a210a5e0baa868d1693159757, matching its included manifest.
- Portable artifact ZIP contained the folder-based package ZIP and SHA256SUMS.txt. The extracted portable package ZIP SHA-256 recomputed as 1ad99467433574aa7b11f86401613f506ac1101a8c77d4c5b2c87f0e8c702b7d, matching its included manifest.
- The outer GitHub artifact transport ZIP hashes were also computed locally; these are transport-container hashes and are not the deliverable hashes above.

This closes the independent checksum-recomputation gate for these exact artifacts. It does not close clean-machine Windows acceptance, real legacy-vault fixture verification, or the remaining manual fault-condition checks.
