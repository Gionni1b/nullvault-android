package com.visepass.data

import android.content.Context
import android.util.Base64
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.visepass.security.AndroidKeystoreHeaderIntegritySigner
import com.visepass.security.EncryptedPayload
import com.visepass.security.HeaderIntegritySigner
import com.visepass.security.KdfAlgorithm
import com.visepass.security.KdfSpec
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.vaultHeaderDataStore: DataStore<Preferences> by
  preferencesDataStore(name = "visepass_vault_header")

data class VaultHeaderState(
  val isInitialized: Boolean = false,
  val kdfSpec: KdfSpec? = null,
  val masterWrappedVaultKey: EncryptedPayload? = null,
  val masterWrapVersion: Int = 1,
  val biometricEnabled: Boolean = false,
  val biometricWrappedVaultKey: EncryptedPayload? = null,
  val bioWrapVersion: Int = 1,
  val autoLockTimeoutSeconds: Int = 0,
  val clipboardTimeoutSeconds: Int = 30,
  val dynamicColorEnabled: Boolean = false,
  val failedUnlockAttempts: Int = 0,
  val lockoutUntilEpochMillis: Long = 0L,
  val lockoutUntilElapsedMillis: Long = 0L,
  val lockoutBootCount: Int = 0,
  val isIntegrityTampered: Boolean = false,
)

interface VaultHeaderGateway {
  val headerFlow: Flow<VaultHeaderState>
  suspend fun getHeader(): VaultHeaderState
  suspend fun saveInitialHeader(
    kdfSpec: KdfSpec,
    masterWrappedVaultKey: EncryptedPayload,
    wrapVersion: Int = 2,
  )
  suspend fun updateMasterWrapper(
    kdfSpec: KdfSpec,
    masterWrappedVaultKey: EncryptedPayload,
    wrapVersion: Int = 2,
  )
  suspend fun saveBiometricWrapper(
    biometricWrappedVaultKey: EncryptedPayload,
    wrapVersion: Int = 2,
  )
  suspend fun clearBiometricWrapper()
  suspend fun setAutoLockTimeoutSeconds(seconds: Int)
  suspend fun setClipboardTimeoutSeconds(seconds: Int)
  suspend fun setDynamicColorEnabled(enabled: Boolean)
  suspend fun recordUnlockFailure(
    failedAttempts: Int,
    lockoutUntilEpochMillis: Long,
    lockoutUntilElapsedMillis: Long = 0L,
    lockoutBootCount: Int = 0,
  )
  suspend fun resetUnlockFailures(clearTamperAndSafeLock: Boolean = false)
}

class VaultHeaderStore internal constructor(
  private val dataStore: DataStore<Preferences>,
  private val integritySigner: HeaderIntegritySigner = AndroidKeystoreHeaderIntegritySigner(),
) : VaultHeaderGateway {
  constructor(
    context: Context,
    integritySigner: HeaderIntegritySigner = AndroidKeystoreHeaderIntegritySigner(),
  ) : this(
    dataStore = context.applicationContext.vaultHeaderDataStore,
    integritySigner = integritySigner,
  )

  private object Keys {
    val INITIALIZED = booleanPreferencesKey("vault_initialized")
    val KDF_ALGORITHM = stringPreferencesKey("kdf_algorithm")
    val KDF_SALT = stringPreferencesKey("kdf_salt")
    val KDF_MEMORY_KIB = intPreferencesKey("kdf_memory_kib")
    val KDF_ITERATIONS = intPreferencesKey("kdf_iterations")
    val KDF_PARALLELISM = intPreferencesKey("kdf_parallelism")
    val MASTER_WRAPPED_IV = stringPreferencesKey("master_wrapped_iv")
    val MASTER_WRAPPED_KEY = stringPreferencesKey("master_wrapped_key")
    val MASTER_WRAP_VERSION = intPreferencesKey("master_wrap_version")
    val BIOMETRIC_ENABLED = booleanPreferencesKey("biometric_enabled")
    val BIOMETRIC_WRAPPED_IV = stringPreferencesKey("biometric_wrapped_iv")
    val BIOMETRIC_WRAPPED_KEY = stringPreferencesKey("biometric_wrapped_key")
    val BIO_WRAP_VERSION = intPreferencesKey("bio_wrap_version")
    val AUTO_LOCK_SECONDS = intPreferencesKey("auto_lock_seconds")
    val CLIPBOARD_SECONDS = intPreferencesKey("clipboard_seconds")
    val DYNAMIC_COLOR = booleanPreferencesKey("dynamic_color")
    val FAILED_ATTEMPTS = intPreferencesKey("failed_unlock_attempts")
    val LOCKOUT_UNTIL_MS = longPreferencesKey("lockout_until_epoch_ms")
    val LOCKOUT_ELAPSED_MS = longPreferencesKey("lockout_until_elapsed_ms")
    val LOCKOUT_BOOT_COUNT = intPreferencesKey("lockout_boot_count")
    val INTEGRITY_TAMPER_LOCKED = booleanPreferencesKey("integrity_tamper_locked")
    val HEADER_MAC = stringPreferencesKey("header_hmac_sha256")
  }

  override val headerFlow: Flow<VaultHeaderState> =
    dataStore.data.map { prefs -> prefs.toHeaderState(integritySigner) }

  override suspend fun getHeader(): VaultHeaderState =
    dataStore.data.first().toHeaderState(integritySigner)

  override suspend fun saveInitialHeader(
    kdfSpec: KdfSpec,
    masterWrappedVaultKey: EncryptedPayload,
    wrapVersion: Int,
  ) {
    editSigned(allowDuringTamper = true) { prefs ->
      prefs[Keys.INITIALIZED] = true
      prefs[Keys.KDF_ALGORITHM] = kdfSpec.algorithm.name
      prefs[Keys.KDF_SALT] = encode(kdfSpec.salt)
      prefs[Keys.KDF_MEMORY_KIB] = kdfSpec.memoryKiB
      prefs[Keys.KDF_ITERATIONS] = kdfSpec.iterations
      prefs[Keys.KDF_PARALLELISM] = kdfSpec.parallelism
      prefs[Keys.MASTER_WRAPPED_IV] = encode(masterWrappedVaultKey.iv)
      prefs[Keys.MASTER_WRAPPED_KEY] = encode(masterWrappedVaultKey.ciphertextWithTag)
      prefs[Keys.MASTER_WRAP_VERSION] = wrapVersion
      prefs[Keys.BIOMETRIC_ENABLED] = false
      prefs.remove(Keys.BIOMETRIC_WRAPPED_IV)
      prefs.remove(Keys.BIOMETRIC_WRAPPED_KEY)
      prefs.remove(Keys.BIO_WRAP_VERSION)
      prefs[Keys.FAILED_ATTEMPTS] = 0
      prefs[Keys.LOCKOUT_UNTIL_MS] = 0L
      prefs.remove(Keys.LOCKOUT_ELAPSED_MS)
      prefs.remove(Keys.LOCKOUT_BOOT_COUNT)
      prefs.remove(Keys.INTEGRITY_TAMPER_LOCKED)
    }
  }

  override suspend fun updateMasterWrapper(
    kdfSpec: KdfSpec,
    masterWrappedVaultKey: EncryptedPayload,
    wrapVersion: Int,
  ) {
    editSigned { prefs ->
      prefs[Keys.KDF_ALGORITHM] = kdfSpec.algorithm.name
      prefs[Keys.KDF_SALT] = encode(kdfSpec.salt)
      prefs[Keys.KDF_MEMORY_KIB] = kdfSpec.memoryKiB
      prefs[Keys.KDF_ITERATIONS] = kdfSpec.iterations
      prefs[Keys.KDF_PARALLELISM] = kdfSpec.parallelism
      prefs[Keys.MASTER_WRAPPED_IV] = encode(masterWrappedVaultKey.iv)
      prefs[Keys.MASTER_WRAPPED_KEY] = encode(masterWrappedVaultKey.ciphertextWithTag)
      prefs[Keys.MASTER_WRAP_VERSION] = wrapVersion
    }
  }

  override suspend fun saveBiometricWrapper(
    biometricWrappedVaultKey: EncryptedPayload,
    wrapVersion: Int,
  ) {
    editSigned { prefs ->
      prefs[Keys.BIOMETRIC_ENABLED] = true
      prefs[Keys.BIOMETRIC_WRAPPED_IV] = encode(biometricWrappedVaultKey.iv)
      prefs[Keys.BIOMETRIC_WRAPPED_KEY] = encode(biometricWrappedVaultKey.ciphertextWithTag)
      prefs[Keys.BIO_WRAP_VERSION] = wrapVersion
    }
  }

  override suspend fun clearBiometricWrapper() {
    editSigned { prefs ->
      prefs[Keys.BIOMETRIC_ENABLED] = false
      prefs.remove(Keys.BIOMETRIC_WRAPPED_IV)
      prefs.remove(Keys.BIOMETRIC_WRAPPED_KEY)
      prefs.remove(Keys.BIO_WRAP_VERSION)
    }
  }

  override suspend fun setAutoLockTimeoutSeconds(seconds: Int) {
    editSigned { prefs -> prefs[Keys.AUTO_LOCK_SECONDS] = seconds }
  }

  override suspend fun setClipboardTimeoutSeconds(seconds: Int) {
    editSigned { prefs -> prefs[Keys.CLIPBOARD_SECONDS] = seconds }
  }

  override suspend fun setDynamicColorEnabled(enabled: Boolean) {
    editSigned { prefs -> prefs[Keys.DYNAMIC_COLOR] = enabled }
  }

  override suspend fun recordUnlockFailure(
    failedAttempts: Int,
    lockoutUntilEpochMillis: Long,
    lockoutUntilElapsedMillis: Long,
    lockoutBootCount: Int,
  ) {
    editSigned { prefs ->
      prefs[Keys.FAILED_ATTEMPTS] = failedAttempts
      prefs[Keys.LOCKOUT_UNTIL_MS] = lockoutUntilEpochMillis
      if (lockoutUntilElapsedMillis > 0L) {
        prefs[Keys.LOCKOUT_ELAPSED_MS] = lockoutUntilElapsedMillis
      } else {
        prefs.remove(Keys.LOCKOUT_ELAPSED_MS)
      }
      if (lockoutBootCount > 0) {
        prefs[Keys.LOCKOUT_BOOT_COUNT] = lockoutBootCount
      } else {
        prefs.remove(Keys.LOCKOUT_BOOT_COUNT)
      }
    }
  }

  override suspend fun resetUnlockFailures(clearTamperAndSafeLock: Boolean) {
    editSigned(allowDuringTamper = clearTamperAndSafeLock) { prefs ->
      prefs[Keys.FAILED_ATTEMPTS] = 0
      prefs[Keys.LOCKOUT_UNTIL_MS] = 0L
      prefs.remove(Keys.LOCKOUT_ELAPSED_MS)
      prefs.remove(Keys.LOCKOUT_BOOT_COUNT)
      if (clearTamperAndSafeLock) {
        prefs.remove(Keys.INTEGRITY_TAMPER_LOCKED)
        prefs[Keys.AUTO_LOCK_SECONDS] = 0
        prefs[Keys.CLIPBOARD_SECONDS] = 15
        prefs[Keys.BIOMETRIC_ENABLED] = false
        prefs.remove(Keys.BIOMETRIC_WRAPPED_IV)
        prefs.remove(Keys.BIOMETRIC_WRAPPED_KEY)
        prefs.remove(Keys.BIO_WRAP_VERSION)
      }
    }
  }

  private suspend fun editSigned(
    allowDuringTamper: Boolean = false,
    block: (MutablePreferences) -> Unit,
  ) {
    dataStore.edit { prefs ->
      val wasIntegrityValid = verifyHeaderIntegrity(prefs, integritySigner)
      block(prefs)
      if (!wasIntegrityValid && !allowDuringTamper) {
        // Never allow an attacker to launder a tampered header into a valid signature on failed auth.
        prefs[Keys.INTEGRITY_TAMPER_LOCKED] = true
        prefs[Keys.AUTO_LOCK_SECONDS] = 0
        prefs[Keys.CLIPBOARD_SECONDS] = 15
        prefs[Keys.BIOMETRIC_ENABLED] = false
        prefs.remove(Keys.BIOMETRIC_WRAPPED_IV)
        prefs.remove(Keys.BIOMETRIC_WRAPPED_KEY)
        prefs.remove(Keys.BIO_WRAP_VERSION)
      }
      val canonical = canonicalHeaderBytes(prefs, defaultDynamic = false)
      prefs[Keys.HEADER_MAC] = encode(integritySigner.sign(canonical))
    }
  }

  private fun hasAnyPolicyState(prefs: Preferences): Boolean {
    val initialized = prefs[Keys.INITIALIZED] ?: false
    return initialized ||
      prefs.contains(Keys.HEADER_MAC) ||
      prefs.contains(Keys.INTEGRITY_TAMPER_LOCKED) ||
      prefs.contains(Keys.AUTO_LOCK_SECONDS) ||
      prefs.contains(Keys.CLIPBOARD_SECONDS) ||
      prefs.contains(Keys.FAILED_ATTEMPTS) ||
      prefs.contains(Keys.LOCKOUT_UNTIL_MS) ||
      prefs.contains(Keys.LOCKOUT_ELAPSED_MS) ||
      prefs.contains(Keys.LOCKOUT_BOOT_COUNT)
  }

  private fun verifyHeaderIntegrity(prefs: Preferences, signer: HeaderIntegritySigner): Boolean {
    if (prefs[Keys.INTEGRITY_TAMPER_LOCKED] == true) return false
    if (!hasAnyPolicyState(prefs)) return true

    val macStr = prefs[Keys.HEADER_MAC] ?: return false
    val macBytes = runCatching { decode(macStr) }.getOrNull() ?: return false
    if (signer.verify(canonicalHeaderBytes(prefs, defaultDynamic = false), macBytes)) {
      return true
    }
    // Backward compatibility for v1 headers written when dynamicColorEnabled defaulted to true
    // and Keys.DYNAMIC_COLOR was never explicitly persisted.
    return !prefs.contains(Keys.DYNAMIC_COLOR) &&
      signer.verify(canonicalHeaderBytes(prefs, defaultDynamic = true), macBytes)
  }

  private fun Preferences.toHeaderState(signer: HeaderIntegritySigner): VaultHeaderState {
    val initialized = this[Keys.INITIALIZED] ?: false
    val hasPolicy = hasAnyPolicyState(this)
    val tampered = hasPolicy && !verifyHeaderIntegrity(this, signer)

    val algoName = this[Keys.KDF_ALGORITHM]
    val saltStr = this[Keys.KDF_SALT]
    val masterIvStr = this[Keys.MASTER_WRAPPED_IV]
    val masterKeyStr = this[Keys.MASTER_WRAPPED_KEY]

    val kdfSpec =
      if (algoName != null && saltStr != null) {
        val algo = runCatching { KdfAlgorithm.valueOf(algoName) }.getOrNull()
        if (algo != null) {
          KdfSpec(
            algorithm = algo,
            salt = decode(saltStr),
            memoryKiB = this[Keys.KDF_MEMORY_KIB] ?: 65_536,
            iterations = this[Keys.KDF_ITERATIONS] ?: 3,
            parallelism = this[Keys.KDF_PARALLELISM] ?: 1,
          )
        } else {
          null
        }
      } else {
        null
      }

    val masterWrapped =
      if (masterIvStr != null && masterKeyStr != null) {
        EncryptedPayload(iv = decode(masterIvStr), ciphertextWithTag = decode(masterKeyStr))
      } else {
        null
      }

    val bioIvStr = this[Keys.BIOMETRIC_WRAPPED_IV]
    val bioKeyStr = this[Keys.BIOMETRIC_WRAPPED_KEY]
    val bioEnabled =
      !tampered && (this[Keys.BIOMETRIC_ENABLED] ?: false) && bioIvStr != null && bioKeyStr != null
    val bioWrapped =
      if (bioEnabled) {
        EncryptedPayload(iv = decode(bioIvStr), ciphertextWithTag = decode(bioKeyStr))
      } else {
        null
      }

    return VaultHeaderState(
      isInitialized = initialized && kdfSpec != null && masterWrapped != null,
      kdfSpec = kdfSpec,
      masterWrappedVaultKey = masterWrapped,
      masterWrapVersion = this[Keys.MASTER_WRAP_VERSION] ?: 1,
      biometricEnabled = bioEnabled,
      biometricWrappedVaultKey = bioWrapped,
      bioWrapVersion = this[Keys.BIO_WRAP_VERSION] ?: 1,
      autoLockTimeoutSeconds = if (tampered) 0 else (this[Keys.AUTO_LOCK_SECONDS] ?: 0),
      clipboardTimeoutSeconds = if (tampered) 15 else (this[Keys.CLIPBOARD_SECONDS] ?: 30),
      dynamicColorEnabled = this[Keys.DYNAMIC_COLOR] ?: false,
      failedUnlockAttempts = this[Keys.FAILED_ATTEMPTS] ?: 0,
      lockoutUntilEpochMillis = this[Keys.LOCKOUT_UNTIL_MS] ?: 0L,
      lockoutUntilElapsedMillis = this[Keys.LOCKOUT_ELAPSED_MS] ?: 0L,
      lockoutBootCount = this[Keys.LOCKOUT_BOOT_COUNT] ?: 0,
      isIntegrityTampered = tampered,
    )
  }

  private fun canonicalHeaderBytes(
    prefs: Preferences,
    defaultDynamic: Boolean = false,
  ): ByteArray {
    return buildString {
      append("v1|")
      append(prefs[Keys.INITIALIZED] ?: false).append('|')
      append(prefs[Keys.KDF_ALGORITHM].orEmpty()).append('|')
      append(prefs[Keys.KDF_SALT].orEmpty()).append('|')
      append(prefs[Keys.KDF_MEMORY_KIB] ?: 0).append('|')
      append(prefs[Keys.KDF_ITERATIONS] ?: 0).append('|')
      append(prefs[Keys.KDF_PARALLELISM] ?: 0).append('|')
      append(prefs[Keys.MASTER_WRAPPED_IV].orEmpty()).append('|')
      append(prefs[Keys.MASTER_WRAPPED_KEY].orEmpty()).append('|')
      append(prefs[Keys.BIOMETRIC_ENABLED] ?: false).append('|')
      append(prefs[Keys.BIOMETRIC_WRAPPED_IV].orEmpty()).append('|')
      append(prefs[Keys.BIOMETRIC_WRAPPED_KEY].orEmpty()).append('|')
      append(prefs[Keys.AUTO_LOCK_SECONDS] ?: 0).append('|')
      append(prefs[Keys.CLIPBOARD_SECONDS] ?: 30).append('|')
      append(prefs[Keys.DYNAMIC_COLOR] ?: defaultDynamic).append('|')
      append(prefs[Keys.FAILED_ATTEMPTS] ?: 0).append('|')
      append(prefs[Keys.LOCKOUT_UNTIL_MS] ?: 0L)
      prefs[Keys.LOCKOUT_ELAPSED_MS]?.let { append("|le=").append(it) }
      prefs[Keys.LOCKOUT_BOOT_COUNT]?.let { append("|lbc=").append(it) }
      prefs[Keys.MASTER_WRAP_VERSION]?.let { append("|mwv=").append(it) }
      prefs[Keys.BIO_WRAP_VERSION]?.let { append("|bwv=").append(it) }
      if (prefs[Keys.INTEGRITY_TAMPER_LOCKED] == true) {
        append("|tl=true")
      }
    }.toByteArray(Charsets.UTF_8)
  }

  private fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

  private fun decode(value: String): ByteArray = Base64.decode(value, Base64.NO_WRAP)
}
