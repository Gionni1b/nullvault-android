package com.keyguard.data

import com.keyguard.security.AesGcmCipher
import com.keyguard.security.EncryptedPayload
import com.keyguard.security.KeyDerivationEngine
import com.keyguard.security.KeystoreBiometricManager
import com.keyguard.security.SecretChars
import com.keyguard.security.SessionKeyHolder
import com.keyguard.security.UnlockRateLimiter
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import java.util.UUID
import javax.crypto.Cipher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json

sealed interface UnlockResult {
  data object Success : UnlockResult

  data class InvalidCredentials(
    val failedAttempts: Int = 1,
    val cooldownSeconds: Int = 0,
  ) : UnlockResult

  data class LockedOut(val remainingSeconds: Int) : UnlockResult

  data class Error(val message: String) : UnlockResult
}

sealed interface EphemeralResult<out T> {
  data class Success<T>(val value: T) : EphemeralResult<T>

  data class InvalidCredentials(
    val failedAttempts: Int = 1,
    val cooldownSeconds: Int = 0,
  ) : EphemeralResult<Nothing>

  data class LockedOut(val remainingSeconds: Int) : EphemeralResult<Nothing>

  data class Error(val message: String) : EphemeralResult<Nothing>
}

interface EphemeralVaultSession {
  suspend fun listMatchingEntries(packageName: String?, webDomain: String?): List<VaultEntry>

  suspend fun listAllEntries(): List<VaultEntry>

  suspend fun saveOrUpdateCredential(
    title: String,
    packageOrDomain: String,
    username: String,
    passwordChars: CharArray,
  )
}

class VaultRepository(
  private val vaultDao: VaultDao,
  private val headerStore: VaultHeaderGateway,
  private val kdfEngine: KeyDerivationEngine,
  private val sessionKeyHolder: SessionKeyHolder,
  private val biometricManager: KeystoreBiometricManager,
  private val clockMillis: () -> Long = { System.currentTimeMillis() },
  private val elapsedClockMillis: () -> Long = { 0L },
  private val bootCountProvider: () -> Int = { 0 },
  private val verifiedBrowserChecker: ((String) -> Boolean)? = null,
) {
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }
  private val repoScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
  private val authMutex = Mutex()
  private val entriesMutex = Mutex()
  private val entriesSnapshotLock = Any()

  val headerFlow: Flow<VaultHeaderState> = headerStore.headerFlow
  val isUnlocked: StateFlow<Boolean> = sessionKeyHolder.isUnlocked

  private val _decryptedEntries = MutableStateFlow<List<VaultEntry>>(emptyList())
  val decryptedEntries: StateFlow<List<VaultEntry>> = _decryptedEntries.asStateFlow()

  init {
    repoScope.launch {
      combine(sessionKeyHolder.isUnlocked, vaultDao.observeAllEntries()) { unlocked, entities ->
        unlocked to entities
      }.collectLatest { (unlocked, entities) ->
        entriesMutex.withLock {
          if (!unlocked || !sessionKeyHolder.hasKey()) {
            clearDecryptedEntriesLocked()
          } else {
            val decrypted =
              sessionKeyHolder.withVaultKey { keyBytes ->
                decryptEntities(keyBytes, entities)
              } ?: emptyList()
            publishDecryptedEntriesLocked(decrypted)
          }
        }
      }
    }
  }

  suspend fun getHeader(): VaultHeaderState = headerStore.getHeader()

  fun remainingCooldownSeconds(header: VaultHeaderState): Int {
    return UnlockRateLimiter.remainingCooldownSeconds(
      lockoutUntilEpochMillis = header.lockoutUntilEpochMillis,
      nowEpochMillis = clockMillis(),
      lockoutUntilElapsedMillis = header.lockoutUntilElapsedMillis,
      nowElapsedMillis = elapsedClockMillis(),
      lockoutBootCount = header.lockoutBootCount,
      currentBootCount = bootCountProvider(),
    )
  }

  suspend fun createVault(masterPassword: CharArray): Result<Unit> {
    return authMutex.withLock {
      try {
        val derived = kdfEngine.deriveNewKey(masterPassword)
        val vaultKey = AesGcmCipher.generateVaultKey()
        try {
          val wrapped =
            AesGcmCipher.encrypt(
              keyBytes = derived.keyBytes,
              plaintext = vaultKey,
              aad = MASTER_KEY_WRAP_AAD_V2,
            )
          headerStore.saveInitialHeader(
            kdfSpec = derived.spec,
            masterWrappedVaultKey = wrapped,
            wrapVersion = VAULT_KEY_WRAP_VERSION_V2,
          )
          sessionKeyHolder.unlock(vaultKey)
          refreshEntriesNow()
          Result.success(Unit)
        } finally {
          AesGcmCipher.wipe(vaultKey, derived.keyBytes)
        }
      } catch (e: Exception) {
        Result.failure(e)
      } finally {
        AesGcmCipher.wipe(masterPassword)
      }
    }
  }

  suspend fun unlockWithMasterPassword(masterPassword: CharArray): UnlockResult {
    return authMutex.withLock {
      try {
        val header = headerStore.getHeader()
        val kdfSpec = header.kdfSpec
        val wrapped = header.masterWrappedVaultKey
        if (!header.isInitialized || kdfSpec == null || wrapped == null) {
          return@withLock UnlockResult.Error("Vault is not initialized.")
        }

        val activeCooldown = remainingCooldownSeconds(header)
        if (activeCooldown > 0) {
          return@withLock UnlockResult.LockedOut(activeCooldown)
        }

        val kek = kdfEngine.deriveKey(masterPassword, kdfSpec)
        var vaultKey: ByteArray? = null
        try {
          vaultKey = unwrapMasterVaultKey(kek, wrapped, header.masterWrapVersion)
          if (header.failedUnlockAttempts > 0 || header.lockoutUntilEpochMillis > 0L || header.isIntegrityTampered) {
            headerStore.resetUnlockFailures(clearTamperAndSafeLock = header.isIntegrityTampered)
          }
          sessionKeyHolder.unlock(vaultKey)
          refreshEntriesNow()
          UnlockResult.Success
        } catch (_: GeneralSecurityException) {
          recordMasterFailure(header)
        } finally {
          AesGcmCipher.wipe(kek, vaultKey)
        }
      } catch (e: Exception) {
        UnlockResult.Error(e.message ?: "Unable to unlock vault.")
      } finally {
        AesGcmCipher.wipe(masterPassword)
      }
    }
  }

  suspend fun verifyMasterPasswordForReauth(masterPassword: CharArray): UnlockResult {
    return authMutex.withLock {
      try {
        val header = headerStore.getHeader()
        val kdfSpec = header.kdfSpec
        val wrapped = header.masterWrappedVaultKey
        if (!header.isInitialized || kdfSpec == null || wrapped == null) {
          return@withLock UnlockResult.Error("Vault is not initialized.")
        }

        val activeCooldown = remainingCooldownSeconds(header)
        if (activeCooldown > 0) {
          return@withLock UnlockResult.LockedOut(activeCooldown)
        }

        val kek = kdfEngine.deriveKey(masterPassword, kdfSpec)
        var vaultKey: ByteArray? = null
        try {
          vaultKey = unwrapMasterVaultKey(kek, wrapped, header.masterWrapVersion)
          if (header.failedUnlockAttempts > 0 || header.lockoutUntilEpochMillis > 0L || header.isIntegrityTampered) {
            headerStore.resetUnlockFailures(clearTamperAndSafeLock = header.isIntegrityTampered)
          }
          UnlockResult.Success
        } catch (_: GeneralSecurityException) {
          recordMasterFailure(header)
        } finally {
          AesGcmCipher.wipe(kek, vaultKey)
        }
      } catch (e: Exception) {
        UnlockResult.Error(e.message ?: "Re-authentication failed.")
      } finally {
        AesGcmCipher.wipe(masterPassword)
      }
    }
  }

  suspend fun unlockWithBiometricCipher(authedCipher: Cipher): UnlockResult {
    return try {
      val header = headerStore.getHeader()
      if (header.isIntegrityTampered) {
        return UnlockResult.Error(
          "Vault header integrity check failed. Unlock with your Master Password to restore security settings.",
        )
      }
      val wrapped = header.biometricWrappedVaultKey
        ?: return UnlockResult.Error("Biometric unlock is not configured.")
      var vaultKey: ByteArray? = null
      try {
        vaultKey =
          withContext(Dispatchers.Default) {
            if (header.bioWrapVersion >= VAULT_KEY_WRAP_VERSION_V2) {
              authedCipher.updateAAD(BIO_KEY_WRAP_AAD_V2)
            }
            authedCipher.doFinal(wrapped.ciphertextWithTag)
          }
        if (header.failedUnlockAttempts > 0 || header.lockoutUntilEpochMillis > 0L) {
          headerStore.resetUnlockFailures()
        }
        sessionKeyHolder.unlock(vaultKey)
        refreshEntriesNow()
        UnlockResult.Success
      } catch (_: GeneralSecurityException) {
        UnlockResult.Error("Biometric decryption failed. Please use your Master Password.")
      } finally {
        AesGcmCipher.wipe(vaultKey)
      }
    } catch (e: Exception) {
      UnlockResult.Error(e.message ?: "Biometric unlock failed.")
    }
  }

  suspend fun enableBiometricUnlock(authedEncryptCipher: Cipher): Result<Unit> {
    return try {
      val encrypted =
        sessionKeyHolder.withVaultKey { vaultKey ->
          authedEncryptCipher.updateAAD(BIO_KEY_WRAP_AAD_V2)
          val iv = authedEncryptCipher.iv
          val ciphertext = authedEncryptCipher.doFinal(vaultKey)
          EncryptedPayload(iv = iv, ciphertextWithTag = ciphertext)
        } ?: return Result.failure(IllegalStateException("Vault must be unlocked to enable biometrics."))
      headerStore.saveBiometricWrapper(encrypted, wrapVersion = VAULT_KEY_WRAP_VERSION_V2)
      Result.success(Unit)
    } catch (e: Exception) {
      Result.failure(e)
    }
  }

  suspend fun disableBiometricUnlock() {
    biometricManager.deleteBiometricKey()
    headerStore.clearBiometricWrapper()
  }

  suspend fun changeMasterPassword(
    currentPassword: CharArray,
    newPassword: CharArray,
  ): UnlockResult {
    return authMutex.withLock {
      try {
        val header = headerStore.getHeader()
        val currentSpec = header.kdfSpec
        val currentWrapped = header.masterWrappedVaultKey
        if (!header.isInitialized || currentSpec == null || currentWrapped == null) {
          return@withLock UnlockResult.Error("Vault is not initialized.")
        }

        val activeCooldown = remainingCooldownSeconds(header)
        if (activeCooldown > 0) {
          return@withLock UnlockResult.LockedOut(activeCooldown)
        }

        val currentKek = kdfEngine.deriveKey(currentPassword, currentSpec)
        var vaultKey: ByteArray? = null
        try {
          vaultKey =
            try {
              unwrapMasterVaultKey(currentKek, currentWrapped, header.masterWrapVersion)
            } catch (_: GeneralSecurityException) {
              return@withLock recordMasterFailure(header)
            }

          if (header.failedUnlockAttempts > 0 || header.lockoutUntilEpochMillis > 0L || header.isIntegrityTampered) {
            headerStore.resetUnlockFailures(clearTamperAndSafeLock = header.isIntegrityTampered)
          }

          val newDerived = kdfEngine.deriveNewKey(newPassword)
          try {
            val reWrapped =
              AesGcmCipher.encrypt(
                keyBytes = newDerived.keyBytes,
                plaintext = vaultKey,
                aad = MASTER_KEY_WRAP_AAD_V2,
              )
            headerStore.updateMasterWrapper(
              kdfSpec = newDerived.spec,
              masterWrappedVaultKey = reWrapped,
              wrapVersion = VAULT_KEY_WRAP_VERSION_V2,
            )
            UnlockResult.Success
          } finally {
            AesGcmCipher.wipe(newDerived.keyBytes)
          }
        } finally {
          AesGcmCipher.wipe(currentKek, vaultKey)
        }
      } catch (e: Exception) {
        UnlockResult.Error(e.message ?: "Failed to update Master Password.")
      } finally {
        AesGcmCipher.wipe(currentPassword, newPassword)
      }
    }
  }

  fun lockVault() {
    sessionKeyHolder.lock()
    clearDecryptedEntriesLocked()
  }

  suspend fun upsertEntry(entry: VaultEntry): Result<Unit> {
    return withContext(Dispatchers.Default) {
      try {
        val entity =
          sessionKeyHolder.withVaultKey { keyBytes ->
            encryptEntry(keyBytes, entry)
          } ?: return@withContext Result.failure(IllegalStateException("Vault is locked."))

        vaultDao.upsertEntry(entity)
        refreshEntriesNow()
        Result.success(Unit)
      } finally {
        entry.wipePassword()
      }
    }
  }

  suspend fun deleteEntry(id: String) {
    vaultDao.deleteEntryById(id)
    refreshEntriesNow()
  }

  suspend fun findMatchingEntries(packageName: String?, webDomain: String?): List<VaultEntry> {
    if (!sessionKeyHolder.hasKey()) return emptyList()
    val activeEntries = synchronized(entriesSnapshotLock) { _decryptedEntries.value }
    return AutofillMatchingPolicy.filterMatchingEntries(
      entries = activeEntries,
      packageName = packageName,
      webDomain = webDomain,
      browserTrustOverride = verifiedBrowserChecker,
    )
  }

  suspend fun saveOrUpdateAutofillCredential(
    title: String,
    packageOrDomain: String,
    username: String,
    passwordChars: CharArray,
  ): Boolean {
    return withContext(Dispatchers.Default) {
      try {
        if (!sessionKeyHolder.hasKey()) return@withContext false
        val allEntities = vaultDao.getAllEntries()
        val result =
          sessionKeyHolder.withVaultKey { keyBytes ->
            upsertWithKey(keyBytes, allEntities, title, packageOrDomain, username, passwordChars)
          } ?: return@withContext false
        vaultDao.upsertEntry(result)
        refreshEntriesNow()
        true
      } finally {
        AesGcmCipher.wipe(passwordChars)
      }
    }
  }

  suspend fun previewChromeCsvImport(inputStream: InputStream): Result<CsvImportPreview> {
    return withContext(Dispatchers.IO) {
      runCatching {
        if (!sessionKeyHolder.hasKey()) {
          throw IllegalStateException("Vault must be unlocked to import passwords.")
        }
        val entities = vaultDao.getAllEntries()
        val decryptedExisting =
          sessionKeyHolder.withVaultKey { keyBytes ->
            decryptEntities(keyBytes, entities)
          } ?: throw IllegalStateException("Vault must be unlocked to import passwords.")
        try {
          ChromeCsvCodec.parse(inputStream = inputStream, existingEntries = decryptedExisting)
        } finally {
          decryptedExisting.forEach { it.wipePassword() }
        }
      }
    }
  }

  suspend fun commitChromeCsvImport(
    preview: CsvImportPreview,
    strategy: CsvDuplicateStrategy,
  ): Result<CsvImportSummary> {
    return withContext(Dispatchers.Default) {
      try {
        if (!sessionKeyHolder.hasKey()) {
          return@withContext Result.failure(IllegalStateException("Vault must be unlocked to import."))
        }

        val currentEntities = vaultDao.getAllEntries()
        val now = clockMillis()
        val summaryAndEntities =
          sessionKeyHolder.withVaultKey { keyBytes ->
            val decryptedExisting = decryptEntities(keyBytes, currentEntities)
            val existingDbIds = decryptedExisting.mapTo(HashSet()) { it.id }
            val existingByKey =
              decryptedExisting.associateBy {
                ChromeCsvCodec.duplicateKey(it.packageOrDomain, it.username)
              }.toMutableMap()

            val toUpsertById = LinkedHashMap<String, EncryptedEntryEntity>()
            var importedNew = 0
            val overwrittenIds = HashSet<String>()
            var skippedDups = 0
            var mergedDuplicates = 0
            val seenCsvThisImport = HashMap<Pair<String, String>, VaultEntry>()
            val temporaryEntriesToWipe = mutableListOf<VaultEntry>()

            try {
              for ((index, candidate) in preview.candidates.withIndex()) {
                val key = ChromeCsvCodec.duplicateKey(candidate.packageOrDomain, candidate.username)
                val existing = existingByKey[key] ?: seenCsvThisImport[key]
                val ts = now + index

                if (existing != null) {
                  when (strategy) {
                    CsvDuplicateStrategy.SKIP -> {
                      skippedDups++
                    }
                    CsvDuplicateStrategy.OVERWRITE -> {
                      val mergedEntry =
                        VaultEntry(
                          id = existing.id,
                          title = candidate.title.ifBlank { existing.title },
                          packageOrDomain = candidate.packageOrDomain.ifBlank { existing.packageOrDomain },
                          username = candidate.username.ifBlank { existing.username },
                          passwordSecret = candidate.passwordSecret.copy(),
                          notes = candidate.notes.ifBlank { existing.notes },
                          updatedAtEpochMs = ts,
                        )
                      temporaryEntriesToWipe.add(mergedEntry)
                      toUpsertById[mergedEntry.id] = encryptEntry(keyBytes, mergedEntry)
                      existingByKey[key] = mergedEntry
                      seenCsvThisImport[key] = mergedEntry
                      if (existing.id in existingDbIds && overwrittenIds.add(existing.id)) {
                        // Count unique existing vault entries overwritten cleanly.
                      } else {
                        mergedDuplicates++
                      }
                    }
                  }
                } else {
                  val newEntry =
                    buildEntryFromCsvCandidate(
                      candidate = candidate,
                      id = UUID.randomUUID().toString(),
                      updatedAtEpochMs = ts,
                    )
                  temporaryEntriesToWipe.add(newEntry)
                  toUpsertById[newEntry.id] = encryptEntry(keyBytes, newEntry)
                  existingByKey[key] = newEntry
                  seenCsvThisImport[key] = newEntry
                  importedNew++
                }
              }
            } finally {
              decryptedExisting.forEach { it.wipePassword() }
              temporaryEntriesToWipe.forEach { it.wipePassword() }
              seenCsvThisImport.values.forEach { it.wipePassword() }
            }

            CsvImportSummary(
              importedNewCount = importedNew,
              overwrittenCount = overwrittenIds.size,
              skippedDuplicatesCount = skippedDups,
              skippedInvalidCount = preview.skippedInvalidCount,
              mergedDuplicatesCount = mergedDuplicates,
            ) to toUpsertById.values.toList()
          } ?: return@withContext Result.failure(IllegalStateException("Vault is locked."))

        val (summary, entities) = summaryAndEntities
        if (entities.isNotEmpty()) {
          vaultDao.upsertEntries(entities)
          refreshEntriesNow()
        }
        Result.success(summary)
      } catch (e: Exception) {
        Result.failure(e)
      } finally {
        preview.wipe()
      }
    }
  }

  suspend fun exportChromeCsv(outputStream: OutputStream): Result<Int> {
    return withContext(Dispatchers.IO) {
      runCatching {
        if (!sessionKeyHolder.hasKey()) {
          throw IllegalStateException("Vault must be unlocked to export passwords.")
        }
        val entities = vaultDao.getAllEntries()
        val entries =
          sessionKeyHolder.withVaultKey { keyBytes ->
            decryptEntities(keyBytes, entities)
          } ?: throw IllegalStateException("Vault is locked.")
        try {
          ChromeCsvCodec.write(outputStream = outputStream, entries = entries)
        } finally {
          entries.forEach { it.wipePassword() }
        }
      }
    }
  }

  /**
   * Unlocks the VaultKey strictly inside an ephemeral buffer for a single Autofill
   * onFillRequest or onSaveRequest transaction, then zeroes VaultKey and KEK immediately
   * without unlocking the background session.
   */
  suspend fun <T> withEphemeralVaultKeyFromMasterPassword(
    masterPassword: CharArray,
    block: suspend (EphemeralVaultSession) -> T,
  ): EphemeralResult<T> {
    var vaultKey: ByteArray? = null
    return try {
      val authOutcome: Any =
        authMutex.withLock {
          val header = headerStore.getHeader()
          val kdfSpec = header.kdfSpec
          val wrapped = header.masterWrappedVaultKey
          if (!header.isInitialized || kdfSpec == null || wrapped == null) {
            return@withLock EphemeralResult.Error("Vault is not initialized.")
          }

          val activeCooldown = remainingCooldownSeconds(header)
          if (activeCooldown > 0) {
            return@withLock EphemeralResult.LockedOut(activeCooldown)
          }

          val kek = kdfEngine.deriveKey(masterPassword, kdfSpec)
          try {
            val unwrapped =
              try {
                unwrapMasterVaultKey(kek, wrapped, header.masterWrapVersion)
              } catch (_: GeneralSecurityException) {
                return@withLock when (val failure = recordMasterFailure(header)) {
                  is UnlockResult.LockedOut -> EphemeralResult.LockedOut(failure.remainingSeconds)
                  is UnlockResult.InvalidCredentials ->
                    EphemeralResult.InvalidCredentials(
                      failedAttempts = failure.failedAttempts,
                      cooldownSeconds = failure.cooldownSeconds,
                    )
                  is UnlockResult.Error -> EphemeralResult.Error(failure.message)
                  UnlockResult.Success -> EphemeralResult.Error("Authentication error.")
                }
              }

            if (header.failedUnlockAttempts > 0 || header.lockoutUntilEpochMillis > 0L || header.isIntegrityTampered) {
              headerStore.resetUnlockFailures(clearTamperAndSafeLock = header.isIntegrityTampered)
            }
            unwrapped
          } finally {
            AesGcmCipher.wipe(kek)
          }
        }

      when (authOutcome) {
        is EphemeralResult.Error -> authOutcome
        is EphemeralResult.LockedOut -> authOutcome
        is EphemeralResult.InvalidCredentials -> authOutcome
        is ByteArray -> {
          vaultKey = authOutcome
          val value = block(createEphemeralSession(vaultKey))
          EphemeralResult.Success(value)
        }
        else -> EphemeralResult.Error("Autofill unlock failed.")
      }
    } catch (e: Exception) {
      EphemeralResult.Error(e.message ?: "Autofill unlock failed.")
    } finally {
      AesGcmCipher.wipe(masterPassword)
      AesGcmCipher.wipe(vaultKey)
    }
  }

  /**
   * Unwraps the VaultKey via Biometric CryptoObject strictly for a single Autofill
   * transaction and immediately zeroes the key afterward.
   */
  suspend fun <T> withEphemeralVaultKeyFromBiometric(
    authedCipher: Cipher,
    block: suspend (EphemeralVaultSession) -> T,
  ): EphemeralResult<T> {
    var vaultKey: ByteArray? = null
    return try {
      val header = headerStore.getHeader()
      if (header.isIntegrityTampered) {
        return EphemeralResult.Error(
          "Vault header integrity check failed. Use Master Password to unlock.",
        )
      }
      val wrapped = header.biometricWrappedVaultKey
        ?: return EphemeralResult.Error("Biometric unlock is not configured.")
      vaultKey =
        try {
          withContext(Dispatchers.Default) {
            if (header.bioWrapVersion >= VAULT_KEY_WRAP_VERSION_V2) {
              authedCipher.updateAAD(BIO_KEY_WRAP_AAD_V2)
            }
            authedCipher.doFinal(wrapped.ciphertextWithTag)
          }
        } catch (_: GeneralSecurityException) {
          return EphemeralResult.Error("Biometric decryption failed.")
        }

      if (header.failedUnlockAttempts > 0 || header.lockoutUntilEpochMillis > 0L) {
        headerStore.resetUnlockFailures()
      }

      val value = block(createEphemeralSession(vaultKey))
      EphemeralResult.Success(value)
    } catch (e: Exception) {
      EphemeralResult.Error(e.message ?: "Biometric autofill unlock failed.")
    } finally {
      AesGcmCipher.wipe(vaultKey)
    }
  }

  suspend fun setAutoLockTimeoutSeconds(seconds: Int) =
    headerStore.setAutoLockTimeoutSeconds(seconds)

  suspend fun setClipboardTimeoutSeconds(seconds: Int) =
    headerStore.setClipboardTimeoutSeconds(seconds)

  suspend fun setDynamicColorEnabled(enabled: Boolean) =
    headerStore.setDynamicColorEnabled(enabled)

  private fun unwrapMasterVaultKey(
    kek: ByteArray,
    wrapped: EncryptedPayload,
    wrapVersion: Int,
  ): ByteArray {
    val aad = if (wrapVersion >= VAULT_KEY_WRAP_VERSION_V2) MASTER_KEY_WRAP_AAD_V2 else null
    return AesGcmCipher.decrypt(keyBytes = kek, payload = wrapped, aad = aad)
  }

  private suspend fun recordMasterFailure(header: VaultHeaderState): UnlockResult {
    val assessment =
      UnlockRateLimiter.recordFailure(
        currentFailedAttempts = header.failedUnlockAttempts,
        nowEpochMillis = clockMillis(),
        nowElapsedMillis = elapsedClockMillis(),
        currentBootCount = bootCountProvider(),
        tamperedState = header.isIntegrityTampered,
      )
    headerStore.recordUnlockFailure(
      failedAttempts = assessment.failedAttempts,
      lockoutUntilEpochMillis = assessment.lockoutUntilEpochMillis,
      lockoutUntilElapsedMillis = assessment.lockoutUntilElapsedMillis,
      lockoutBootCount = assessment.lockoutBootCount,
    )
    return if (assessment.cooldownSeconds > 0) {
      UnlockResult.LockedOut(assessment.cooldownSeconds)
    } else {
      UnlockResult.InvalidCredentials(
        failedAttempts = assessment.failedAttempts,
        cooldownSeconds = 0,
      )
    }
  }

  private fun createEphemeralSession(vaultKey: ByteArray): EphemeralVaultSession {
    return object : EphemeralVaultSession {
      override suspend fun listMatchingEntries(
        packageName: String?,
        webDomain: String?,
      ): List<VaultEntry> =
        withContext(Dispatchers.Default) {
          val entities = vaultDao.getAllEntries()
          val decrypted = decryptEntities(vaultKey, entities)
          val matched =
            AutofillMatchingPolicy.filterMatchingEntries(
              entries = decrypted,
              packageName = packageName,
              webDomain = webDomain,
              browserTrustOverride = verifiedBrowserChecker,
            )
          val matchedIds = matched.mapTo(HashSet()) { it.id }
          decrypted.forEach { entry ->
            if (entry.id !in matchedIds) entry.wipePassword()
          }
          matched
        }

      override suspend fun listAllEntries(): List<VaultEntry> =
        withContext(Dispatchers.Default) {
          val entities = vaultDao.getAllEntries()
          decryptEntities(vaultKey, entities)
        }

      override suspend fun saveOrUpdateCredential(
        title: String,
        packageOrDomain: String,
        username: String,
        passwordChars: CharArray,
      ) {
        withContext(Dispatchers.Default) {
          try {
            val entities = vaultDao.getAllEntries()
            val entity = upsertWithKey(keyBytes = vaultKey, entities = entities, title = title, packageOrDomain = packageOrDomain, username = username, passwordChars = passwordChars)
            vaultDao.upsertEntry(entity)
          } finally {
            AesGcmCipher.wipe(passwordChars)
          }
        }
      }
    }
  }

  private suspend fun refreshEntriesNow() {
    entriesMutex.withLock {
      if (!sessionKeyHolder.hasKey()) {
        clearDecryptedEntriesLocked()
        return
      }
      val entities = vaultDao.getAllEntries()
      val decrypted =
        sessionKeyHolder.withVaultKey { keyBytes ->
          decryptEntities(keyBytes, entities)
        } ?: emptyList()
      publishDecryptedEntriesLocked(decrypted)
    }
  }

  private fun publishDecryptedEntriesLocked(decrypted: List<VaultEntry>) {
    synchronized(entriesSnapshotLock) {
      if (sessionKeyHolder.hasKey()) {
        _decryptedEntries.value = decrypted
        return
      }
    }
    decrypted.forEach { it.wipePassword() }
    clearDecryptedEntriesLocked()
  }

  private fun clearDecryptedEntriesLocked() {
    val previous =
      synchronized(entriesSnapshotLock) {
        val prev = _decryptedEntries.value
        _decryptedEntries.value = emptyList()
        prev
      }
    previous.forEach { it.wipePassword() }
  }

  private fun encryptEntry(keyBytes: ByteArray, entry: VaultEntry): EncryptedEntryEntity {
    val id = entry.id.ifBlank { UUID.randomUUID().toString() }
    val now = if (entry.updatedAtEpochMs > 0L) entry.updatedAtEpochMs else System.currentTimeMillis()
    return entry.usePasswordChars { pwChars ->
      val payload =
        VaultEntryPayload(
          title = entry.title,
          packageOrDomain = entry.packageOrDomain,
          username = entry.username,
          password = pwChars.copyOf(),
          notes = entry.notes,
          updatedAtEpochMs = now,
        )
      val payloadBytes =
        try {
          json.encodeToString(VaultEntryPayload.serializer(), payload).toByteArray(Charsets.UTF_8)
        } finally {
          payload.wipe()
        }
      try {
        val encrypted =
          AesGcmCipher.encrypt(
            keyBytes = keyBytes,
            plaintext = payloadBytes,
            aad = id.toByteArray(Charsets.UTF_8),
          )
        EncryptedEntryEntity(
          id = id,
          iv = encrypted.iv,
          encryptedPayload = encrypted.ciphertextWithTag,
          updatedAtEpochMs = now,
        )
      } finally {
        AesGcmCipher.wipe(payloadBytes)
      }
    }
  }

  private fun decryptEntities(
    keyBytes: ByteArray,
    entities: List<EncryptedEntryEntity>,
  ): List<VaultEntry> {
    return entities.mapNotNull { entity ->
      var plaintext: ByteArray? = null
      try {
        plaintext =
          AesGcmCipher.decrypt(
            keyBytes = keyBytes,
            payload = EncryptedPayload(iv = entity.iv, ciphertextWithTag = entity.encryptedPayload),
            aad = entity.id.toByteArray(Charsets.UTF_8),
          )
        val payload = json.decodeFromString(VaultEntryPayload.serializer(), String(plaintext, Charsets.UTF_8))
        try {
          VaultEntry(
            id = entity.id,
            title = payload.title,
            packageOrDomain = payload.packageOrDomain,
            username = payload.username,
            passwordChars = payload.password,
            notes = payload.notes,
            updatedAtEpochMs = payload.updatedAtEpochMs,
          )
        } finally {
          payload.wipe()
        }
      } catch (_: Exception) {
        null
      } finally {
        AesGcmCipher.wipe(plaintext)
      }
    }
  }

  private fun upsertWithKey(
    keyBytes: ByteArray,
    entities: List<EncryptedEntryEntity>,
    title: String,
    packageOrDomain: String,
    username: String,
    passwordChars: CharArray,
  ): EncryptedEntryEntity {
    val all = decryptEntities(keyBytes, entities)
    try {
      val existing =
        all.firstOrNull { entry ->
          entry.username.equals(username, ignoreCase = true) &&
            AutofillMatchingPolicy.identifiersMatch(entry.packageOrDomain, packageOrDomain)
        }
      val now = System.currentTimeMillis()
      val updated =
        if (existing != null) {
          existing.copy(
            title = existing.title.ifBlank { title },
            packageOrDomain = existing.packageOrDomain.ifBlank { packageOrDomain },
            passwordChars = passwordChars.copyOf(),
            updatedAtEpochMs = now,
          )
        } else {
          VaultEntry(
            id = UUID.randomUUID().toString(),
            title = title,
            packageOrDomain = packageOrDomain,
            username = username,
            passwordChars = passwordChars.copyOf(),
            notes = "",
            updatedAtEpochMs = now,
          )
        }
      return try {
        encryptEntry(keyBytes, updated)
      } finally {
        updated.wipePassword()
      }
    } finally {
      all.forEach { it.wipePassword() }
    }
  }

  companion object {
    const val VAULT_KEY_WRAP_VERSION_V1 = 1
    const val VAULT_KEY_WRAP_VERSION_V2 = 2
    val MASTER_KEY_WRAP_AAD_V2 = "nullvault:vault-key:master:v2".toByteArray(Charsets.UTF_8)
    val BIO_KEY_WRAP_AAD_V2 = "nullvault:vault-key:bio:v2".toByteArray(Charsets.UTF_8)

    fun filterMatchingEntries(
      entries: List<VaultEntry>,
      packageName: String?,
      webDomain: String?,
    ): List<VaultEntry> =
      AutofillMatchingPolicy.filterMatchingEntries(entries, packageName, webDomain)
  }
}
