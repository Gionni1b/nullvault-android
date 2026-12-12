# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version / Branch | Supported |
| :--- | :--- |
| `main` (latest release) | Yes |
| Older tags / forks | No |

---

## Verifiable Security Invariants

NullVault is designed so its core isolation guarantees can be audited directly from source and build artifacts:

* **Zero Network & External Storage Permissions:** The merged release manifest declares no `INTERNET`, `ACCESS_NETWORK_STATE`, `READ_EXTERNAL_STORAGE`, or `MANAGE_EXTERNAL_STORAGE` permissions.
* **Backup & Cleartext Isolation:** `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, and explicit `backup_rules.xml` / `data_extraction_rules.xml` exclusions block ADB and cloud extraction of Room and DataStore files.
* **Key Hierarchy & Domain Separation:**
  * Per-entry credentials (`VaultEntryPayload`) are encrypted with **AES-256-GCM** using a random 256-bit `VaultKey` and entry-ID AAD.
  * Master-password wrapping derives a KEK via **Argon2id** (`64 MiB`, `t=3`, `p=1`) with AAD `nullvault:vault-key:master:v2`.
  * Biometric wrapping uses a `BIOMETRIC_STRONG` AES-256 key (`StrongBox` with `TEE` fallback) invalidated on biometric enrollment changes, bound to AAD `nullvault:vault-key:bio:v2`.
* **Header Integrity & Fail-Safe Defaults:** Security metadata in `VaultHeaderStore` is authenticated with an `AndroidKeyStore` **HMAC-SHA256** key (`keyguard_header_hmac_v1`). Any verification failure forces strict defaults (`autoLock = 0s`, `clipboard = 15s`, biometrics disabled) until a valid Master Password decryption succeeds.
* **UI Surface Hardening:** `FLAG_SECURE` and `filterTouchesWhenObscured = true` are enforced across `MainActivity`, `AutofillUnlockActivity`, dialogs, and bottom sheets.

---

## Threat Model & Known Limitations

1. **Rooted or Compromised Devices:** While the vault is unlocked, decrypted entries and session key material reside in process memory. On devices with root privileges, an unlocked bootloader, or attached debuggers, runtime memory cannot be isolated from privileged attackers. Set auto-lock to `Immediate (0s)` and disable biometric unlock in high-risk environments.
2. **Plaintext CSV Exports:** Exporting via SAF creates an unencrypted `.csv` file on user-selected storage. Permanently delete the file (including system trash) immediately after importing into your destination browser, and never open untrusted CSV files in spreadsheet applications due to formula injection risks.
3. **No Password Recovery:** Because no keys or backups leave the device, forgetting the Master Password results in permanent, unrecoverable loss of vault data.

---

## Release & Contributor Hygiene

* **Secrets Exclusion:** Never commit private `.jks` / `.keystore` signing keys, `.env` files, or `.csv` exports.
* **Merged Manifest Audit:** Before publishing a release build, inspect `app/build/intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml` to verify `android:allowBackup="false"` and confirm no network or storage permissions were introduced by dependencies.
* **Non-Destructive Database Migrations:** Any schema version increment in `VaultDatabase` must update `version` and register an explicit `Migration` in `VaultDatabase.MIGRATIONS`.

---

## Reporting a Vulnerability

If you identify a cryptographic flaw, Autofill matching bypass, memory/surface leak, or persistence vulnerability:

1. **Do not open a public GitHub issue** with exploit details or reproduction steps prior to a coordinated fix.
2. Submit a private report via **GitHub Security Advisories** (*Security → Advisories → Report a vulnerability*).
3. Include:
   * App version or commit SHA and Android API level.
   * Affected Gradle module(s) and security impact.
   * Minimal reproduction steps or a failing unit / Robolectric test case.

Reports are acknowledged promptly, triaged for severity, and patched prior to public advisory disclosure.
