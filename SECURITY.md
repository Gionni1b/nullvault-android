# Security Policy

## Security Architecture

NullVault operates offline-first without network or external storage permissions, verifiable in the merged release manifest and source modules:

- **No Network or Broad Storage:** Zero `INTERNET`, `ACCESS_NETWORK_STATE`, `READ_EXTERNAL_STORAGE`, or `MANAGE_EXTERNAL_STORAGE` permissions.
- **Backup Isolation:** `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, and restrictive `backup_rules.xml` / `data_extraction_rules.xml` policies prevent ADB and cloud backups of the Room database and DataStore files.
- **Authenticated Encryption:** A 256-bit `VaultKey` encrypts each credential (`VaultEntryPayload`) via `AES-256-GCM` with entry-ID AAD. `VaultKey` is wrapped with an `Argon2id`-derived key (`64 MiB`, `t=3`, `p=1`, domain-separated AAD `nullvault:vault-key:master:v2`).
- **Hardware Keystore & Integrity:** Biometric unlock uses a `BIOMETRIC_STRONG` AES-256 key (`StrongBox` with `TEE` fallback) invalidated on biometric enrollment changes (`nullvault:vault-key:bio:v2`). Security metadata in `VaultHeaderStore` is signed with an `AndroidKeyStore` `HMAC-SHA256` key (`keyguard_header_hmac_v1`); verification failures enforce safe defaults (`autoLock = 0s`, `clipboard = 15s`, biometrics off) until a valid Master Password AEAD decryption succeeds.
- **Surface Protection:** `FLAG_SECURE` and `filterTouchesWhenObscured = true` are enforced across `MainActivity`, `AutofillUnlockActivity`, dialogs, and bottom sheets.

---

## Threat Model & Known Limitations

1. **Compromised or Rooted Devices:** While the vault is unlocked, decrypted entries and session state reside in process memory. On devices with root access, an unlocked bootloader, or attached system debuggers, local runtime memory cannot be isolated from privileged attackers. Keep auto-lock set to `Immediate (0s)` and disable biometrics in high-risk environments.
2. **Unencrypted CSV Exports:** Exporting credentials via SAF produces a plaintext `.csv` file. Delete the file permanently (including system trash) immediately after importing it into your destination browser, and do not open untrusted CSVs in spreadsheet software due to formula/CSV injection risks.
3. **No Account or Password Recovery:** Because no keys leave the device and backups are disabled, forgetting your Master Password results in permanent data loss.

---

## Contributor & Release Verification

- **No Secrets in Git:** Ensure private `.jks` / `.keystore` files, `.env` files, and `.csv` exports remain untracked.
- **Release Manifest Check:** Inspect `app/build/intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml` before publishing a release to confirm `android:allowBackup="false"` and the absence of network or storage permissions.
- **Non-Destructive Migrations:** Any schema increment to `VaultDatabase` must update `version` and register an explicit `Migration` in `VaultDatabase.MIGRATIONS`.

---

## Reporting a Vulnerability

If you discover a cryptographic flaw, Autofill matching bypass, memory/surface leak, or persistence issue:

1. **Do not open a public issue** with exploit details or reproduction steps before a fix is released.
2. Submit a private report via **GitHub Security Advisories** (*Security → Advisories → Report a vulnerability* in the NullVault repository).
3. Include, where applicable:
   - App version / commit SHA and Android API level.
   - Affected module(s) and security impact.
   - Minimal reproduction steps or unit/Robolectric test cases.

Maintainers will acknowledge the report, assess severity, and coordinate a patch and advisory prior to public disclosure.
