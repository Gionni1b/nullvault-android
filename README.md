<div align="center">

<img src="assets/logo-mark.svg" alt="VisePass Logo" width="80" height="80" />

# VisePass

**Offline-first Android password manager. Zero network permissions, authenticated local encryption, and native system autofill.**

[![License](https://img.shields.io/badge/License-Apache_2.0-111111?style=flat-square)](LICENSE)
[![CI](https://github.com/Gionni1b/visepass-android/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/Gionni1b/visepass-android/actions/workflows/ci.yml)
[![Android](https://img.shields.io/badge/Android-8.0%2B_(API_26)-111111?style=flat-square&logo=android&logoColor=white)](#building--testing)
[![Network Permission](https://img.shields.io/badge/Network_Permission-None-00C853?style=flat-square)](#security-overview)
[![Security Policy](https://img.shields.io/badge/Security-Policy-111111?style=flat-square)](SECURITY.md)

[Features](#features) · [Architecture](#architecture) · [Security](#security-overview) · [Autofill & CSV](#autofill--portability) · [Build](#building--testing)

<br />

<img src="assets/hero-preview.svg" alt="VisePass App Preview" width="100%" />

</div>

---

## Features

* **Zero Network & Storage Footprint** — Declares no `INTERNET`, `ACCESS_NETWORK_STATE`, `READ_EXTERNAL_STORAGE`, or `MANAGE_EXTERNAL_STORAGE` permissions. No cloud sync, no telemetry, no analytics SDKs.
* **Authenticated Local Vault** — Every credential is encrypted individually with **AES-256-GCM** under a 256-bit `VaultKey`, derived via **Argon2id** (`64 MiB`, `t=3`, `p=1`) and optionally wrapped with **Android Keystore** biometrics (`StrongBox` / `TEE`).
* **Tamper-Evident Settings** — Security preferences are signed with an `AndroidKeyStore` **HMAC-SHA256** key and automatically revert to strict defaults if altered outside the app.
* **Native Android Autofill** — Ephemeral single-use unlock flow for filling and saving credentials across native apps and verified web browsers.
* **Chrome & Brave CSV Portability** — Streaming RFC-4180 CSV import and export through Android's Storage Access Framework (SAF) with duplicate resolution and re-authentication checks.

---

## Architecture

VisePass isolates cryptographic primitives, persistence, and autofill surfaces into four focused Gradle modules:

| Module | Responsibility |
| :--- | :--- |
| `:app` | Jetpack Compose Material 3 UI, `VaultViewModel`, lifecycle lock enforcement, and `MainActivity`. |
| `:security` | `Argon2idKeyDerivationEngine`, `AesGcmCipher`, `SessionKeyHolder`, `KeystoreBiometricManager`, `AndroidKeystoreHeaderIntegritySigner`, `UnlockRateLimiter`, `SecureClipboardManager`, `PasswordGenerator`. |
| `:data` | `VaultRepository`, `VaultDatabase` (Room), `VaultHeaderStore` (HMAC-signed Preferences DataStore), `AutofillMatchingPolicy`, `ChromeCsvCodec`, `VisePassContainer`. |
| `:autofill` | `VisePassAutofillService`, `AutofillUnlockActivity`, `AutofillResponseFactory`, `PendingAutofillSaveStore`. |

---

## Security Overview

| Control | Implementation |
| :--- | :--- |
| **Vault Encryption** | Per-entry **AES-256-GCM** (96-bit random IV, 128-bit tag) with entry `id` bound as Additional Authenticated Data (AAD). |
| **Key Derivation** | **Argon2id** (`64 MiB` memory, `3` iterations, `1` lane, `16`-byte salt via `argon2kt`) wrapping `VaultKey` with domain-separated AAD. |
| **Biometric Unlock** | `BIOMETRIC_STRONG` AES-256 key in `AndroidKeyStore` (`StrongBox` with `TEE` fallback), invalidated on new biometric enrollment. |
| **Header Integrity** | Preferences DataStore signed via `AndroidKeyStore` **HMAC-SHA256** (`visepass_header_hmac_v1`). |
| **Brute-Force Defense** | `Mutex`-serialized verification with progressive cooldowns (`5s`, `15s`, `30s`, `60s`) after 3 failures using `elapsedRealtime` and `BOOT_COUNT`. |
| **Surface & Memory Hygiene** | `android:allowBackup="false"`, `FLAG_SECURE`, `filterTouchesWhenObscured`, instant lock on `ACTION_SCREEN_OFF`, and explicit zeroing of keys, search queries, and clipboard tokens. |

<details>
<summary><strong>Cryptographic & Hardening Internals</strong></summary>

* **Domain-Separated Key Wrapping:** Master-password wrapping uses AAD `visepass:vault-key:master:v2`; biometric key wrapping uses `visepass:vault-key:bio:v2`.
* **KDF Fallback Policy:** Falls back to **PBKDF2-HMAC-SHA256** (`600,000` iterations) strictly on `LinkageError` if the native JNI library cannot load; `OutOfMemoryError` is surfaced explicitly rather than silently downgrading.
* **Reduced String Retention:** Passwords inside encrypted JSON payloads are serialized as UTF-16 codepoint arrays (`CharArrayAsCodepointsSerializer`) to minimize immutable `String` instances in heap memory.
* **Auto-Lock Scopes:** Configurable background auto-lock (default `0s`), preserving a single-shot grace window scoped strictly to system SAF document pickers.

</details>

> For the full threat model, known limitations, and vulnerability disclosure process, read [`SECURITY.md`](SECURITY.md).

---

## Autofill & Portability

### Android Autofill Matching
* **Native Apps:** Strict case-insensitive `packageName` matching only.
* **Web Browsers:** `webDomain` requests are accepted only from recognized browsers verified on-device via `PackageManager` (installed, non-debuggable, non-debug signing certificate, plus `FLAG_SYSTEM` for legacy `com.android.browser`).
* **Subdomains:** One-way matching allows a saved `example.com` credential to fill `login.example.com` (never the reverse) and blocks shared public suffixes (`SHARED_PUBLIC_SUFFIXES`).
* **Lazy Decryption:** Ephemeral Autofill unlock decrypts only matching entries by default; browsing the full vault requires an explicit action.

### Chrome & Brave CSV Import / Export
* **Import:** Streams RFC-4180 CSV files up to `16 MiB` (`MAX_IMPORT_BYTES`) with UTF-8 BOM handling, 4-column (`name,url,username,password`) or 5-column (`note`) layouts, port/path preservation, and interactive duplicate resolution (*Skip* or *Overwrite*).
* **Export (`visepass-passwords.csv`):** Requires acknowledging an unencrypted-file warning and re-authentication with the Master Password or strong biometrics before opening the system document picker.

> **Plaintext CSV Warning:** Exported CSV files are unencrypted. Import them directly into your destination browser, avoid opening them in spreadsheet editors (CSV formula injection risk), and permanently delete the file immediately afterward.

---

## Schema & Upgrade Compatibility

* **Room Database (`VaultDatabase`):** Versioned with `exportSchema = true` (`data/schemas/`) and explicit `VaultDatabase.MIGRATIONS` — destructive fallback is disabled.
* **Legacy Upgrades:** Supports migrating v1 DataStore headers, v1 un-AAD-tagged master/biometric key wrappers, and legacy JSON string password fields without data loss.

---

## Building & Testing

### Prerequisites
* **JDK:** 17–21
* **Gradle / AGP:** Gradle `9.3.1` · Android Gradle Plugin `9.1.1`
* **Android SDK:** `compileSdk 36` (`minSdk 26`, `targetSdk 36`)

### Commands

```bash
# Run all unit and Robolectric tests across :app, :security, :data, and :autofill
./gradlew testDebugUnitTest

# Assemble debug APK
./gradlew :app:assembleDebug

# Assemble R8-minified release APK (keep signing secrets outside Git)
KEYSTORE_PATH=/path/to/upload.jks \
STORE_PASSWORD=*** \
KEY_PASSWORD=*** \
./gradlew :app:assembleRelease
```

---

## License

Distributed under the **Apache License 2.0**. See [`LICENSE`](LICENSE) for details.
