# Contributing to VisePass

Contributions are welcome via focused pull requests targeting `main`.

## Ground Rules

* **Strict Offline Architecture:** Never add `INTERNET`, `ACCESS_NETWORK_STATE`, `READ_EXTERNAL_STORAGE`, `MANAGE_EXTERNAL_STORAGE`, telemetry, or network SDKs. Keep `android:allowBackup="false"` and `android:usesCleartextTraffic="false"`.
* **No Secrets or Test Exports:** Never commit `.jks` or `.keystore` files, `.env` configs, or `.csv` credential exports.
* **Non-Destructive Database Changes:** Any Room entity or schema change must bump `VaultDatabase` version, register an explicit `Migration` in `VaultDatabase.MIGRATIONS`, and export schemas under `data/schemas/`.

## Development & Testing

Run the full unit and Robolectric suite across `:app`, `:security`, `:data`, and `:autofill` before opening a PR:

```bash
./gradlew testDebugUnitTest
```

Before submitting:
1. Keep changes scoped to a single feature or fix.
2. Add or update unit/Robolectric tests for behavioral, cryptographic, or matching changes.
3. Complete the checklist in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).

## Security-Sensitive Changes

Changes touching key derivation, `AndroidKeyStore`, `VaultHeaderStore`, `AutofillMatchingPolicy`, or clipboard/memory hygiene require tests covering edge cases and failure modes. See [`SECURITY.md`](SECURITY.md) for verifiable invariants and private vulnerability reporting.
