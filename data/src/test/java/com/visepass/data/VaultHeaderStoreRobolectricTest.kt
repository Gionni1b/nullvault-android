package com.visepass.data

import android.util.Base64
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import com.visepass.security.AesGcmCipher
import com.visepass.security.EncryptedPayload
import com.visepass.security.HmacHeaderIntegritySigner
import com.visepass.security.KdfAlgorithm
import com.visepass.security.KdfSpec
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class VaultHeaderStoreRobolectricTest {

  @get:Rule
  val tempDir = TemporaryFolder()

  @Test
  fun `header store defaults dynamicColor to false and blocks hmac tamper laundering`() = runTest {
    val signer = HmacHeaderIntegritySigner("0123456789abcdef0123456789abcdef".toByteArray())
    val rawDs =
      PreferenceDataStoreFactory.create(
        scope = backgroundScope,
        produceFile = { tempDir.newFile("tamper_test.preferences_pb") },
      )
    val store = VaultHeaderStore(dataStore = rawDs, integritySigner = signer)

    // F-11: Default dynamicColorEnabled must be false (Deep Slate & Precision Emerald default).
    val initial = store.getHeader()
    assertFalse(initial.dynamicColorEnabled)
    assertFalse(initial.isIntegrityTampered)

    val spec =
      KdfSpec(
        algorithm = KdfAlgorithm.ARGON2ID,
        salt = AesGcmCipher.generateRandomBytes(16),
        memoryKiB = 65_536,
        iterations = 3,
        parallelism = 1,
      )
    val dummyWrapped = EncryptedPayload(iv = ByteArray(12) { 1 }, ciphertextWithTag = ByteArray(48) { 2 })
    store.saveInitialHeader(spec, dummyWrapped, wrapVersion = 2)
    store.setAutoLockTimeoutSeconds(300)

    val valid = store.getHeader()
    assertFalse(valid.isIntegrityTampered)
    assertEquals(300, valid.autoLockTimeoutSeconds)
    assertFalse(valid.dynamicColorEnabled)

    // Corrupt HMAC directly in DataStore without updating MAC via signer.
    rawDs.edit { prefs ->
      prefs[intPreferencesKey("auto_lock_seconds")] = 99999
      prefs[stringPreferencesKey("header_hmac_sha256")] = "AAAA"
    }

    val afterTamper = store.getHeader()
    assertTrue(afterTamper.isIntegrityTampered)
    assertEquals(0, afterTamper.autoLockTimeoutSeconds)
    assertEquals(15, afterTamper.clipboardTimeoutSeconds)

    // F-02: Failed unlock attempt calls recordUnlockFailure -> MUST NOT launder isIntegrityTampered!
    store.recordUnlockFailure(
      failedAttempts = 3,
      lockoutUntilEpochMillis = 99_999L,
      lockoutUntilElapsedMillis = 5_000L,
      lockoutBootCount = 1,
    )
    val afterFailedAttempt = store.getHeader()
    assertTrue(afterFailedAttempt.isIntegrityTampered)
    assertEquals(0, afterFailedAttempt.autoLockTimeoutSeconds)
    assertEquals(15, afterFailedAttempt.clipboardTimeoutSeconds)
    assertFalse(afterFailedAttempt.biometricEnabled)
    assertEquals(3, afterFailedAttempt.failedUnlockAttempts)

    // Even resetUnlockFailures(clearTamperAndSafeLock = false) cannot clear tamper lock.
    store.resetUnlockFailures(clearTamperAndSafeLock = false)
    assertTrue(store.getHeader().isIntegrityTampered)

    // Only explicit clear after valid Master Password AEAD verification clears tamper lock.
    store.resetUnlockFailures(clearTamperAndSafeLock = true)
    val restored = store.getHeader()
    assertFalse(restored.isIntegrityTampered)
    assertEquals(0, restored.failedUnlockAttempts)
  }

  @Test
  fun `header store accepts legacy v1 mac computed before dynamicColor default change`() = runTest {
    val signer = HmacHeaderIntegritySigner("legacy-hmac-key-32-bytes-minimum!".toByteArray())
    val saltB64 = Base64.encodeToString(ByteArray(16) { 7 }, Base64.NO_WRAP)
    val ivB64 = Base64.encodeToString(ByteArray(12) { 8 }, Base64.NO_WRAP)
    val keyB64 = Base64.encodeToString(ByteArray(48) { 9 }, Base64.NO_WRAP)
    val legacyCanonical =
      "v1|true|ARGON2ID|$saltB64|65536|3|1|$ivB64|$keyB64|false|||0|30|true|0|0"
        .toByteArray(Charsets.UTF_8)
    val legacyMacB64 = Base64.encodeToString(signer.sign(legacyCanonical), Base64.NO_WRAP)

    val rawDs =
      PreferenceDataStoreFactory.create(
        scope = backgroundScope,
        produceFile = { tempDir.newFile("legacy_v1_test.preferences_pb") },
      )
    rawDs.edit { prefs ->
      prefs[booleanPreferencesKey("vault_initialized")] = true
      prefs[stringPreferencesKey("kdf_algorithm")] = "ARGON2ID"
      prefs[stringPreferencesKey("kdf_salt")] = saltB64
      prefs[intPreferencesKey("kdf_memory_kib")] = 65_536
      prefs[intPreferencesKey("kdf_iterations")] = 3
      prefs[intPreferencesKey("kdf_parallelism")] = 1
      prefs[stringPreferencesKey("master_wrapped_iv")] = ivB64
      prefs[stringPreferencesKey("master_wrapped_key")] = keyB64
      prefs[booleanPreferencesKey("biometric_enabled")] = false
      prefs[stringPreferencesKey("header_hmac_sha256")] = legacyMacB64
    }

    val store = VaultHeaderStore(dataStore = rawDs, integritySigner = signer)
    val loaded = store.getHeader()
    assertTrue(loaded.isInitialized)
    assertFalse(loaded.isIntegrityTampered)
    assertFalse(loaded.dynamicColorEnabled)
  }
}
