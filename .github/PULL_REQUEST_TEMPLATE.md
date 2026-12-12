## Summary

<!-- Describe what changed and why. -->

## Verification Checklist

- [ ] `./gradlew testDebugUnitTest` passes across `:app`, `:security`, `:data`, and `:autofill`.
- [ ] Merged release manifest (`app/build/intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml`) declares zero network/storage permissions and preserves `android:allowBackup="false"`.
- [ ] No private `.jks` / `.keystore` signing keys, `.env` files, or `.csv` exports are tracked in this PR.
- [ ] If Room entities changed, `VaultDatabase.MIGRATIONS` and exported schemas in `data/schemas/` are updated without destructive fallback.
