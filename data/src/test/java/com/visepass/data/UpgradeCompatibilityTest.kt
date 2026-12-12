package com.visepass.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.util.Base64
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.visepass.security.AesGcmCipher
import com.visepass.security.Argon2idKeyDerivationEngine
import com.visepass.security.EncryptedPayload
import com.visepass.security.HmacHeaderIntegritySigner
import com.visepass.security.KeystoreBiometricManager
import com.visepass.security.SessionKeyHolder
import java.io.File
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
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
class UpgradeCompatibilityTest {

  @get:Rule
  val tempDir = TemporaryFolder()

  @Test
  fun `room opens existing v1 sqlite database with legacy string payload and missing optional fields`() =
    runTest {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val dbFile = tempDir.newFile("legacy_vault.db")
      val masterPassword = "UpgradeMaster#2026"

      val kdf = Argon2idKeyDerivationEngine()
      val derived = kdf.deriveNewKey(masterPassword.toCharArray())
      val rawVaultKey = AesGcmCipher.generateVaultKey()
      val legacyMasterWrap = AesGcmCipher.encrypt(derived.keyBytes, rawVaultKey, aad = null)

      // Legacy VaultEntryPayload with JSON String password and omitted notes/updatedAtEpochMs fields.
      val legacyId = "legacy-entry-001"
      val legacyJson =
        """{"title":"Legacy Bank","packageOrDomain":"bank.example.com","username":"alice","password":"LegacyStringPw!9"}"""
          .toByteArray(Charsets.UTF_8)
      val encryptedRow =
        AesGcmCipher.encrypt(
          keyBytes = rawVaultKey,
          plaintext = legacyJson,
          aad = legacyId.toByteArray(Charsets.UTF_8),
        )

      // Pre-populate raw SQLite v1 table matching Room's schema before Room opens it.
      val helper =
        object : SQLiteOpenHelper(context, dbFile.absolutePath, null, 1) {
          override fun onCreate(db: SQLiteDatabase) {
            db.execSQL(
              "CREATE TABLE IF NOT EXISTS `vault_entries` (" +
                "`id` TEXT NOT NULL, " +
                "`iv` BLOB NOT NULL, " +
                "`encryptedPayload` BLOB NOT NULL, " +
                "`updatedAtEpochMs` INTEGER NOT NULL, " +
                "PRIMARY KEY(`id`))",
            )
          }

          override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
        }
      helper.writableDatabase.use { sqlite ->
        val values =
          ContentValues().apply {
            put("id", legacyId)
            put("iv", encryptedRow.iv)
            put("encryptedPayload", encryptedRow.ciphertextWithTag)
            put("updatedAtEpochMs", 1700000000000L)
          }
        sqlite.insertOrThrow("vault_entries", null, values)
      }
      helper.close()

      val headerGateway = InMemoryUpgradeHeaderGateway()
      headerGateway.saveInitialHeader(
        kdfSpec = derived.spec,
        masterWrappedVaultKey = legacyMasterWrap,
        wrapVersion = VaultRepository.VAULT_KEY_WRAP_VERSION_V1,
      )
      AesGcmCipher.wipe(derived.keyBytes, rawVaultKey)

      val db =
        Room.databaseBuilder(context, VaultDatabase::class.java, dbFile.absolutePath)
          .addMigrations(*VaultDatabase.MIGRATIONS)
          .allowMainThreadQueries()
          .build()
      try {
        val repo =
          VaultRepository(
            vaultDao = db.vaultDao(),
            headerStore = headerGateway,
            kdfEngine = kdf,
            sessionKeyHolder = SessionKeyHolder(),
            biometricManager = KeystoreBiometricManager(),
          )

        assertEquals(UnlockResult.Success, repo.unlockWithMasterPassword(masterPassword.toCharArray()))
        val entries = repo.findMatchingEntries("com.android.chrome", "bank.example.com")
        assertEquals(1, entries.size)
        val restored = entries.single()
        assertEquals("Legacy Bank", restored.title)
        assertEquals("", restored.notes)
        assertEquals(0L, restored.updatedAtEpochMs)
        restored.usePasswordChars { pw -> assertEquals("LegacyStringPw!9", String(pw)) }
        repo.lockVault()
      } finally {
        db.close()
      }
    }

  @Test
  fun `biometric wrapper supports legacy v1 without aad and upgrades cleanly to v2 with aad`() =
    runTest {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val dbFile = tempDir.newFile("bio_upgrade.db")
      val db =
        Room.databaseBuilder(context, VaultDatabase::class.java, dbFile.absolutePath)
          .addMigrations(*VaultDatabase.MIGRATIONS)
          .allowMainThreadQueries()
          .build()

      try {
        val bioKeyBytes = AesGcmCipher.generateVaultKey()
        val bioKeySpec = SecretKeySpec(bioKeyBytes, "AES")
        val kdf = Argon2idKeyDerivationEngine()
        val headerGateway = InMemoryUpgradeHeaderGateway()
        val repo =
          VaultRepository(
            vaultDao = db.vaultDao(),
            headerStore = headerGateway,
            kdfEngine = kdf,
            sessionKeyHolder = SessionKeyHolder(),
            biometricManager = KeystoreBiometricManager(),
          )

        // Create vault and seed a sample entry.
        repo.createVault("BioUpgrade#2026!".toCharArray()).getOrThrow()
        repo.upsertEntry(
          VaultEntry("entry-bio", "Mail", "mail.example.com", "bob", "MailSecret!1".toCharArray(), "", 10L),
        ).getOrThrow()

        // Wrap VaultKey using legacy v1 biometric wrapper (aad = null).
        val derivedKek = kdf.deriveKey("BioUpgrade#2026!".toCharArray(), headerGateway.getHeader().kdfSpec!!)
        val rawVaultKey =
          AesGcmCipher.decrypt(
            keyBytes = derivedKek,
            payload = headerGateway.getHeader().masterWrappedVaultKey!!,
            aad = VaultRepository.MASTER_KEY_WRAP_AAD_V2,
          )
        val legacyBioWrapped = AesGcmCipher.encrypt(bioKeyBytes, rawVaultKey, aad = null)
        headerGateway.saveBiometricWrapper(legacyBioWrapped, wrapVersion = VaultRepository.VAULT_KEY_WRAP_VERSION_V1)
        AesGcmCipher.wipe(derivedKek, rawVaultKey)
        repo.lockVault()

        // 1. Legacy v1 unlockWithBiometricCipher (no AAD) succeeds.
        val v1DecryptCipher =
          Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(
              Cipher.DECRYPT_MODE,
              bioKeySpec,
              GCMParameterSpec(AesGcmCipher.GCM_TAG_BITS, legacyBioWrapped.iv),
            )
          }
        assertEquals(UnlockResult.Success, repo.unlockWithBiometricCipher(v1DecryptCipher))

        // 2. Legacy v1 ephemeral Autofill unlock (no AAD) succeeds while vault locked.
        repo.lockVault()
        val v1EphemeralCipher =
          Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(
              Cipher.DECRYPT_MODE,
              bioKeySpec,
              GCMParameterSpec(AesGcmCipher.GCM_TAG_BITS, legacyBioWrapped.iv),
            )
          }
        val ephemeral =
          repo.withEphemeralVaultKeyFromBiometric(v1EphemeralCipher) { session ->
            session.listMatchingEntries("com.android.chrome", "mail.example.com")
          }
        assertTrue(ephemeral is EphemeralResult.Success)
        assertEquals(1, (ephemeral as EphemeralResult.Success).value.size)

        // 3. Re-enrolling biometrics upgrades wrapper to v2 with BIO_KEY_WRAP_AAD_V2.
        assertEquals(UnlockResult.Success, repo.unlockWithMasterPassword("BioUpgrade#2026!".toCharArray()))
        val v2EncryptCipher =
          Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, bioKeySpec)
          }
        assertTrue(repo.enableBiometricUnlock(v2EncryptCipher).isSuccess)
        val upgradedHeader = headerGateway.getHeader()
        assertEquals(VaultRepository.VAULT_KEY_WRAP_VERSION_V2, upgradedHeader.bioWrapVersion)
        repo.lockVault()

        val v2DecryptCipher =
          Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(
              Cipher.DECRYPT_MODE,
              bioKeySpec,
              GCMParameterSpec(AesGcmCipher.GCM_TAG_BITS, upgradedHeader.biometricWrappedVaultKey!!.iv),
            )
          }
        assertEquals(UnlockResult.Success, repo.unlockWithBiometricCipher(v2DecryptCipher))
        AesGcmCipher.wipe(bioKeyBytes)
      } finally {
        db.close()
      }
    }

  @Test
  fun `legacy v1 datastore header upgrades smoothly on write without tamper false positive`() =
    runTest {
      val signer = HmacHeaderIntegritySigner("upgrade-compat-hmac-key-32-bytes!".toByteArray())
      val saltB64 = Base64.encodeToString(ByteArray(16) { 3 }, Base64.NO_WRAP)
      val ivB64 = Base64.encodeToString(ByteArray(12) { 4 }, Base64.NO_WRAP)
      val keyB64 = Base64.encodeToString(ByteArray(48) { 5 }, Base64.NO_WRAP)
      val legacyCanonical =
        "v1|true|ARGON2ID|$saltB64|65536|3|1|$ivB64|$keyB64|false|||0|30|true|0|0"
          .toByteArray(Charsets.UTF_8)
      val legacyMac = Base64.encodeToString(signer.sign(legacyCanonical), Base64.NO_WRAP)

      val dsFile = File(tempDir.root, "legacy_upgrade_header.preferences_pb")
      val rawDs =
        PreferenceDataStoreFactory.create(
          scope = backgroundScope,
          produceFile = { dsFile },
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
        prefs[stringPreferencesKey("header_hmac_sha256")] = legacyMac
      }

      val store = VaultHeaderStore(dataStore = rawDs, integritySigner = signer)
      val initialLoaded = store.getHeader()
      assertTrue(initialLoaded.isInitialized)
      assertFalse(initialLoaded.isIntegrityTampered)
      assertEquals(1, initialLoaded.masterWrapVersion)
      assertEquals(1, initialLoaded.bioWrapVersion)

      // Upgrading a setting re-signs cleanly under current canonical layout without losing KDF/wrapper keys.
      store.setClipboardTimeoutSeconds(45)
      val afterEdit = store.getHeader()
      assertFalse(afterEdit.isIntegrityTampered)
      assertEquals(45, afterEdit.clipboardTimeoutSeconds)
      assertEquals(initialLoaded.kdfSpec, afterEdit.kdfSpec)
      assertEquals(initialLoaded.masterWrappedVaultKey, afterEdit.masterWrappedVaultKey)
      assertFalse(afterEdit.dynamicColorEnabled)
    }

  private class InMemoryUpgradeHeaderGateway : VaultHeaderGateway {
    private val state = MutableStateFlow(VaultHeaderState())
    override val headerFlow: Flow<VaultHeaderState> = state.asStateFlow()

    override suspend fun getHeader(): VaultHeaderState = state.value

    override suspend fun saveInitialHeader(
      kdfSpec: com.visepass.security.KdfSpec,
      masterWrappedVaultKey: EncryptedPayload,
      wrapVersion: Int,
    ) {
      state.value =
        state.value.copy(
          isInitialized = true,
          kdfSpec = kdfSpec,
          masterWrappedVaultKey = masterWrappedVaultKey,
          masterWrapVersion = wrapVersion,
        )
    }

    override suspend fun updateMasterWrapper(
      kdfSpec: com.visepass.security.KdfSpec,
      masterWrappedVaultKey: EncryptedPayload,
      wrapVersion: Int,
    ) {
      state.value =
        state.value.copy(
          kdfSpec = kdfSpec,
          masterWrappedVaultKey = masterWrappedVaultKey,
          masterWrapVersion = wrapVersion,
        )
    }

    override suspend fun saveBiometricWrapper(
      biometricWrappedVaultKey: EncryptedPayload,
      wrapVersion: Int,
    ) {
      state.value =
        state.value.copy(
          biometricEnabled = true,
          biometricWrappedVaultKey = biometricWrappedVaultKey,
          bioWrapVersion = wrapVersion,
        )
    }

    override suspend fun clearBiometricWrapper() {
      state.value =
        state.value.copy(
          biometricEnabled = false,
          biometricWrappedVaultKey = null,
          bioWrapVersion = 1,
        )
    }

    override suspend fun setAutoLockTimeoutSeconds(seconds: Int) {
      state.value = state.value.copy(autoLockTimeoutSeconds = seconds)
    }

    override suspend fun setClipboardTimeoutSeconds(seconds: Int) {
      state.value = state.value.copy(clipboardTimeoutSeconds = seconds)
    }

    override suspend fun setDynamicColorEnabled(enabled: Boolean) {
      state.value = state.value.copy(dynamicColorEnabled = enabled)
    }

    override suspend fun recordUnlockFailure(
      failedAttempts: Int,
      lockoutUntilEpochMillis: Long,
      lockoutUntilElapsedMillis: Long,
      lockoutBootCount: Int,
    ) {
      state.value =
        state.value.copy(
          failedUnlockAttempts = failedAttempts,
          lockoutUntilEpochMillis = lockoutUntilEpochMillis,
          lockoutUntilElapsedMillis = lockoutUntilElapsedMillis,
          lockoutBootCount = lockoutBootCount,
        )
    }

    override suspend fun resetUnlockFailures(clearTamperAndSafeLock: Boolean) {
      state.value =
        state.value.copy(
          failedUnlockAttempts = 0,
          lockoutUntilEpochMillis = 0L,
          lockoutUntilElapsedMillis = 0L,
          lockoutBootCount = 0,
          isIntegrityTampered = if (clearTamperAndSafeLock) false else state.value.isIntegrityTampered,
        )
    }
  }
}
