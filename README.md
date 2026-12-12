# NullVault

**NullVault** is an offline-first Android password manager built with Kotlin and Jetpack Compose. It stores all credentials locally with authenticated encryption and declares zero network or external storage permissions.

---

## Key Capabilities

- **Zero Network Footprint:** No `INTERNET` or `ACCESS_NETWORK_STATE` permissions, no analytics, and no cloud sync.
- **Authenticated Local Encryption:** Per-entry AES-256-GCM encryption backed by a 256-bit `VaultKey`, with `Argon2id` master-password key derivation and hardware-backed biometric unlock (`StrongBox` / `TEE`).
- **Tamper-Resistant Preferences:** Security-critical vault settings are authenticated with an `AndroidKeyStore` HMAC-SHA256 key and revert to strict defaults if modified outside the app.
- **Android Autofill Integration:** Single-use unlock flow for filling and saving logins across native apps and verified web browsers, with strict domain and package matching.
- **Chrome & Brave CSV Portability:** Streaming RFC-4180 CSV import and export using Android's Storage Access Framework (SAF) without broad storage permissions.

---

## Architecture

| Module | Scope |
| :--- | :--- |
| `:app` | Jetpack Compose Material 3 UI, `VaultViewModel`, lifecycle locking, and `MainActivity`. |
| `:security` | `Argon2idKeyDerivationEngine`, `AesGcmCipher`, `SessionKeyHolder`, `KeystoreBiometricManager`, `AndroidKeystoreHeaderIntegritySigner`, `UnlockRateLimiter`, `SecureClipboardManager`, `PasswordGenerator`. |
| `:data` | `VaultRepository`, `VaultDatabase` (Room), `VaultHeaderStore` (HMAC-signed Preferences DataStore), `AutofillMatchingPolicy`, `ChromeCsvCodec`, `KeyGuardContainer`. |
| `:autofill` | `KeyGuardAutofillService`, `AutofillUnlockActivity`, `AutofillResponseFactory`, `PendingAutofillSaveStore`. |

---

## Security & Cryptography Summary

1. **Key Hierarchy:** Vault setup generates a random 256-bit `VaultKey`. Each credential (`VaultEntryPayload`) is encrypted individually using **AES-256-GCM** (96-bit random IV, 128-bit tag) with the entry `id` bound as Additional Authenticated Data (AAD). Passwords in JSON payloads are serialized as UTF-16 codepoint arrays (`CharArrayAsCodepointsSerializer`) to limit immutable `String` retention.
2. **Key Derivation (KDF):** Derives the key-encryption key using **Argon2id** (`64 MiB` memory, `3` iterations, `1` lane, `16`-byte salt via `argon2kt`), wrapping `VaultKey` with domain-separated AAD (`nullvault:vault-key:master:v2`). Falls back to **PBKDF2-HMAC-SHA256** (`600,000` iterations) strictly on `LinkageError` if the native JNI library is unavailable; `OutOfMemoryError` is surfaced explicitly rather than silently downgrading.
3. **Biometric Unlock:** Uses a `BIOMETRIC_STRONG` AES-256 key in `AndroidKeyStore` (`StrongBox` with `TEE` fallback), `setInvalidatedByBiometricEnrollment(true)`, and domain-separated AAD (`nullvault:vault-key:bio:v2`).
4. **Metadata Integrity & Rate Limiting:** Header preferences are signed with an `AndroidKeyStore` `HMAC-SHA256` key (`keyguard_header_hmac_v1`, accessible before unlock). Failed unlock, export re-authentication, and password-change attempts are serialized via `Mutex` and enforce progressive cooldowns (`5s`, `15s`, `30s`, `60s`) after 3 failures using monotonic time (`elapsedRealtime`) and `BOOT_COUNT`.
5. **Surface & Memory Hygiene:** `android:allowBackup="false"`, `FLAG_SECURE`, and `filterTouchesWhenObscured = true` across activities, dialogs, and sheets; immediate lock on `ACTION_SCREEN_OFF`; configurable background auto-lock (default `0s`, with a one-shot grace window scoped strictly to SAF document pickers); and immediate zeroing of in-memory keys, search queries, generated passwords, and pending Autofill save tokens upon locking.

For the full threat model, known limitations, and disclosure process, see [`SECURITY.md`](SECURITY.md).

---

## Autofill Behavior

- **Native Apps:** Exact case-insensitive `packageName` matching only.
- **Web Browsers:** `webDomain` requests are accepted only from recognized browsers verified on-device via `PackageManager` (installed, non-debuggable, non-debug signing certificate, plus `FLAG_SYSTEM` for legacy `com.android.browser`).
- **Subdomains:** One-way matching allows a saved `example.com` entry to fill `login.example.com` (never the reverse) and rejects multi-tenant / shared public suffixes (`SHARED_PUBLIC_SUFFIXES`).
- **Lazy Decryption:** Ephemeral Autofill unlock decrypts only matching entries by default; listing the full vault requires an explicit user action.

---

## Chrome & Brave CSV Import / Export

- **Import:** Streams RFC-4180 CSVs up to `16 MiB` (`MAX_IMPORT_BYTES`) with UTF-8 BOM handling, 4-column (`name,url,username,password`) or 5-column (`note`) layouts, port/path preservation, and interactive duplicate resolution (*Skip* or *Overwrite*).
- **Export (`nullvault-passwords.csv`):** Requires acknowledging an unencrypted-file warning and re-authenticating with the Master Password or strong biometrics before launching the system document picker.

> **Plaintext CSV Warning:** Exported CSV files are unencrypted. Import them directly into your target browser, avoid opening them in spreadsheet applications (which can execute formulas via CSV injection), and permanently delete the exported file immediately afterward.

---

## Version Compatibility

- **Room Schema (`VaultDatabase`):** Versioned with `exportSchema = true` (`data/schemas/`) and explicit `VaultDatabase.MIGRATIONS`—destructive fallback is disabled.
- **Headers & Wrappers:** Supports reading and upgrading v1 DataStore headers, v1 un-AAD-tagged master/biometric key wrappers, and legacy JSON string password fields without data loss.

---

## Building & Testing

### Requirements
- JDK 17–21
- Android Gradle Plugin `9.1.1` / Gradle `9.3.1`
- Android SDK `compileSdk 36` (`minSdk 26`, `targetSdk 36`)

### Commands

```bash
# Run all unit and Robolectric tests across :app, :security, :data, and :autofill
./gradlew testDebugUnitTest

# Build debug APK
./gradlew :app:assembleDebug

# Build R8-minified release APK (provide local signing credentials outside Git)
KEYSTORE_PATH=/path/to/upload.jks \
STORE_PASSWORD=*** \
KEY_PASSWORD=*** \
./gradlew :app:assembleRelease
```

Never commit private `.jks` / `.keystore` files, `.env` secrets, or `.csv` password exports.

---

## License

Licensed under the **Apache License 2.0**. See [`LICENSE`](LICENSE) and [`SECURITY.md`](SECURITY.md).
