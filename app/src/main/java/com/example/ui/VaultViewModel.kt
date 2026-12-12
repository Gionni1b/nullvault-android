package com.example.ui

import android.content.Context
import android.net.Uri
import android.view.autofill.AutofillManager
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.keyguard.autofill.PendingAutofillSaveStore
import com.keyguard.data.CsvDuplicateStrategy
import com.keyguard.data.CsvImportPreview
import com.keyguard.data.KeyGuardContainer
import com.keyguard.data.UnlockResult
import com.keyguard.data.VaultEntry
import com.keyguard.data.VaultHeaderState
import com.keyguard.security.AesGcmCipher
import com.keyguard.security.ClipboardClearStatus
import com.keyguard.security.HardwareSecurityLevel
import com.keyguard.security.KeystoreStatus
import com.keyguard.security.PasswordGenerator
import com.keyguard.security.PasswordOptions
import com.keyguard.security.UnlockRateLimiter
import java.util.UUID
import javax.crypto.Cipher
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class CsvExportPhase {
  IDLE,
  WARNING,
  REAUTH,
  READY_FOR_PICKER,
}

data class VaultUiState(
  val isLoadingHeader: Boolean = true,
  val headerState: VaultHeaderState = VaultHeaderState(),
  val isUnlocked: Boolean = false,
  val isBusy: Boolean = false,
  val busyMessage: String? = null,
  val authError: String? = null,
  val cooldownRemainingSeconds: Int = 0,
  val biometricInvalidatedNotice: String? = null,
  val statusMessage: String? = null,
  val entries: List<VaultEntry> = emptyList(),
  val searchQuery: String = "",
  val clipboardStatus: ClipboardClearStatus? = null,
  val keystoreStatus: KeystoreStatus =
    KeystoreStatus(
      hardwareLevel = HardwareSecurityLevel.UNKNOWN,
      biometricAvailable = false,
      keyExists = false,
      keyInvalidated = false,
      detailMessage = "Checking Keystore hardware…",
    ),
  val isAutofillServiceEnabled: Boolean = false,
  val generatorOptions: PasswordOptions = PasswordOptions(),
  val generatedPassword: String = "",
  val csvImportPreview: CsvImportPreview? = null,
  val csvExportPhase: CsvExportPhase = CsvExportPhase.IDLE,
  val csvExportError: String? = null,
) {
  val filteredEntries: List<VaultEntry>
    get() {
      val q = searchQuery.trim().lowercase()
      if (q.isEmpty()) return entries
      return entries.filter { entry ->
        entry.title.lowercase().contains(q) ||
          entry.packageOrDomain.lowercase().contains(q) ||
          entry.username.lowercase().contains(q)
      }
    }
}

private data class LocalTransientState(
  val isBusy: Boolean = false,
  val busyMessage: String? = null,
  val authError: String? = null,
  val cooldownRemainingSeconds: Int = 0,
  val biometricInvalidatedNotice: String? = null,
  val statusMessage: String? = null,
  val searchQuery: String = "",
  val keystoreStatus: KeystoreStatus =
    KeystoreStatus(
      hardwareLevel = HardwareSecurityLevel.UNKNOWN,
      biometricAvailable = false,
      keyExists = false,
      keyInvalidated = false,
      detailMessage = "Checking Keystore hardware…",
    ),
  val isAutofillServiceEnabled: Boolean = false,
  val generatorOptions: PasswordOptions = PasswordOptions(),
  val generatedPassword: String = "",
  val csvImportPreview: CsvImportPreview? = null,
  val csvExportPhase: CsvExportPhase = CsvExportPhase.IDLE,
  val csvExportError: String? = null,
)

class VaultViewModel(
  private val container: KeyGuardContainer,
) : ViewModel() {

  private val repo = container.vaultRepository
  val biometricManager = container.biometricManager

  private val transientState = MutableStateFlow(LocalTransientState())
  private var cooldownJob: Job? = null

  init {
    viewModelScope.launch {
      repo.headerFlow.collect { header ->
        syncCooldownTicker(header)
      }
    }
    viewModelScope.launch {
      repo.isUnlocked.collect { unlocked ->
        if (!unlocked) {
          transientState.value.csvImportPreview?.wipe()
          transientState.update {
            it.copy(
              searchQuery = "",
              generatedPassword = "",
              csvImportPreview = null,
              csvExportPhase = CsvExportPhase.IDLE,
              csvExportError = null,
            )
          }
        } else {
          transientState.update { state ->
            if (state.generatedPassword.isEmpty()) {
              state.copy(generatedPassword = PasswordGenerator.generate(state.generatorOptions))
            } else {
              state
            }
          }
        }
      }
    }
  }

  val uiState: StateFlow<VaultUiState> =
    combine(
      repo.headerFlow,
      repo.isUnlocked,
      repo.decryptedEntries,
      container.clipboardManager.clearStatus,
      transientState,
    ) { header, unlocked, entries, clipboard, local ->
      VaultUiState(
        isLoadingHeader = false,
        headerState = header,
        isUnlocked = unlocked,
        isBusy = local.isBusy,
        busyMessage = local.busyMessage,
        authError = local.authError,
        cooldownRemainingSeconds = local.cooldownRemainingSeconds,
        biometricInvalidatedNotice = local.biometricInvalidatedNotice,
        statusMessage = local.statusMessage,
        entries = entries,
        searchQuery = local.searchQuery,
        clipboardStatus = clipboard,
        keystoreStatus = local.keystoreStatus,
        isAutofillServiceEnabled = local.isAutofillServiceEnabled,
        generatorOptions = local.generatorOptions,
        generatedPassword = local.generatedPassword,
        csvImportPreview = local.csvImportPreview,
        csvExportPhase = local.csvExportPhase,
        csvExportError = local.csvExportError,
      )
    }.stateIn(
      scope = viewModelScope,
      started = SharingStarted.WhileSubscribed(5_000),
      initialValue = VaultUiState(),
    )

  private fun syncCooldownTicker(header: VaultHeaderState) {
    cooldownJob?.cancel()
    if (header.lockoutUntilEpochMillis <= 0L && header.lockoutUntilElapsedMillis <= 0L) {
      transientState.update { it.copy(cooldownRemainingSeconds = 0) }
      return
    }
    cooldownJob =
      viewModelScope.launch {
        while (true) {
          val remaining = repo.remainingCooldownSeconds(header)
          transientState.update { it.copy(cooldownRemainingSeconds = remaining) }
          if (remaining <= 0) break
          delay(500L)
        }
      }
  }

  fun refreshSystemStatus(context: Context) {
    val autofillMgr = context.getSystemService(AutofillManager::class.java)
    val autofillEnabled = autofillMgr?.hasEnabledAutofillServices() == true
    val ksStatus = biometricManager.inspectKeystoreStatus(context)
    transientState.update {
      it.copy(
        keystoreStatus = ksStatus,
        isAutofillServiceEnabled = autofillEnabled,
      )
    }
  }

  fun clearAuthError() {
    transientState.update { it.copy(authError = null) }
  }

  fun clearStatusMessage() {
    transientState.update { it.copy(statusMessage = null) }
  }

  fun clearBiometricNotice() {
    transientState.update { it.copy(biometricInvalidatedNotice = null) }
  }

  fun updateSearchQuery(query: String) {
    transientState.update { it.copy(searchQuery = query) }
  }

  fun createVault(masterPassword: CharArray) {
    viewModelScope.launch {
      transientState.update {
        it.copy(isBusy = true, busyMessage = "Deriving master key…", authError = null)
      }
      val result = repo.createVault(masterPassword)
      transientState.update { state ->
        state.copy(
          isBusy = false,
          busyMessage = null,
          authError = result.exceptionOrNull()?.message,
        )
      }
    }
  }

  fun unlockWithMasterPassword(masterPassword: CharArray) {
    viewModelScope.launch {
      transientState.update {
        it.copy(isBusy = true, busyMessage = "Deriving key & verifying GCM tag…", authError = null)
      }
      val result = repo.unlockWithMasterPassword(masterPassword)
      transientState.update { state ->
        state.copy(
          isBusy = false,
          busyMessage = null,
          authError =
            when (result) {
              UnlockResult.Success -> null
              is UnlockResult.InvalidCredentials -> {
                val left =
                  (UnlockRateLimiter.FREE_ATTEMPTS_BEFORE_LOCKOUT + 1 - result.failedAttempts)
                    .coerceAtLeast(1)
                "Incorrect Master Password ($left attempt(s) before temporary cooldown)."
              }
              is UnlockResult.LockedOut ->
                "Too many incorrect attempts. Try again in ${result.remainingSeconds}s."
              is UnlockResult.Error -> result.message
            },
          biometricInvalidatedNotice =
            if (result == UnlockResult.Success) null else state.biometricInvalidatedNotice,
        )
      }
    }
  }

  fun unlockWithBiometricCipher(cipher: Cipher) {
    viewModelScope.launch {
      transientState.update {
        it.copy(isBusy = true, busyMessage = "Decrypting VaultKey…", authError = null)
      }
      val result = repo.unlockWithBiometricCipher(cipher)
      transientState.update { state ->
        state.copy(
          isBusy = false,
          busyMessage = null,
          authError =
            when (result) {
              UnlockResult.Success -> null
              is UnlockResult.InvalidCredentials -> "Biometric verification failed."
              is UnlockResult.LockedOut ->
                "Too many incorrect attempts. Try again in ${result.remainingSeconds}s."
              is UnlockResult.Error -> result.message
            },
        )
      }
    }
  }

  fun handleBiometricInvalidated(context: Context) {
    viewModelScope.launch {
      repo.disableBiometricUnlock()
      refreshSystemStatus(context)
      transientState.update {
        it.copy(
          biometricInvalidatedNotice =
            "Biometric credentials changed on this device. Unlock with your Master Password and re-enable fingerprint unlock in Settings.",
        )
      }
    }
  }

  fun enableBiometricUnlock(context: Context, authedEncryptCipher: Cipher) {
    viewModelScope.launch {
      val result = repo.enableBiometricUnlock(authedEncryptCipher)
      refreshSystemStatus(context)
      transientState.update {
        it.copy(
          statusMessage =
            if (result.isSuccess) {
              "Biometric unlock enabled."
            } else {
              result.exceptionOrNull()?.message ?: "Failed to enable biometric unlock."
            },
        )
      }
    }
  }

  fun disableBiometricUnlock(context: Context) {
    viewModelScope.launch {
      repo.disableBiometricUnlock()
      refreshSystemStatus(context)
      transientState.update { it.copy(statusMessage = "Biometric unlock disabled.") }
    }
  }

  fun changeMasterPassword(
    currentPassword: CharArray,
    newPassword: CharArray,
    onDone: (Boolean, String?) -> Unit,
  ) {
    viewModelScope.launch {
      transientState.update {
        it.copy(isBusy = true, busyMessage = "Re-wrapping VaultKey with new KEK…")
      }
      val result = repo.changeMasterPassword(currentPassword, newPassword)
      transientState.update { it.copy(isBusy = false, busyMessage = null) }
      when (result) {
        UnlockResult.Success -> {
          transientState.update {
            it.copy(statusMessage = "Master Password updated (VaultKey re-wrapped).")
          }
          onDone(true, null)
        }
        is UnlockResult.InvalidCredentials -> {
          val left =
            (UnlockRateLimiter.FREE_ATTEMPTS_BEFORE_LOCKOUT + 1 - result.failedAttempts)
              .coerceAtLeast(1)
          onDone(false, "Current Master Password is incorrect ($left attempt(s) before cooldown).")
        }
        is UnlockResult.LockedOut ->
          onDone(false, "Too many incorrect attempts. Try again in ${result.remainingSeconds}s.")
        is UnlockResult.Error -> onDone(false, result.message)
      }
    }
  }

  fun saveEntry(
    existingId: String?,
    title: String,
    packageOrDomain: String,
    username: String,
    passwordChars: CharArray,
    notes: String,
  ) {
    viewModelScope.launch {
      try {
        val entry =
          VaultEntry(
            id = existingId ?: UUID.randomUUID().toString(),
            title = title.trim(),
            packageOrDomain = packageOrDomain.trim(),
            username = username.trim(),
            passwordChars = passwordChars,
            notes = notes.trim(),
            updatedAtEpochMs = System.currentTimeMillis(),
          )
        val result = repo.upsertEntry(entry)
        if (result.isFailure) {
          transientState.update {
            it.copy(statusMessage = result.exceptionOrNull()?.message ?: "Could not save entry.")
          }
        }
      } finally {
        AesGcmCipher.wipe(passwordChars)
      }
    }
  }

  fun deleteEntry(id: String) {
    viewModelScope.launch {
      repo.deleteEntry(id)
      transientState.update { it.copy(statusMessage = "Entry deleted.") }
    }
  }

  fun copyEntryPassword(entry: VaultEntry) {
    val timeout = uiState.value.headerState.clipboardTimeoutSeconds
    entry.usePasswordChars { chars ->
      container.clipboardManager.copySensitive(
        label = "Password",
        secret = chars,
        timeoutSeconds = timeout,
      )
    }
  }

  fun copySensitive(label: String, value: String) {
    val timeout = uiState.value.headerState.clipboardTimeoutSeconds
    container.clipboardManager.copySensitive(label = label, secret = value, timeoutSeconds = timeout)
  }

  fun clearClipboardNow() {
    container.clipboardManager.clearNow()
  }

  fun lockNow() {
    transientState.value.csvImportPreview?.wipe()
    container.clearSafPickerGrace()
    repo.lockVault()
    PendingAutofillSaveStore.clearAll()
    transientState.update {
      it.copy(
        searchQuery = "",
        authError = null,
        generatedPassword = "",
        csvImportPreview = null,
        csvExportPhase = CsvExportPhase.IDLE,
        csvExportError = null,
      )
    }
  }

  fun beginSafDocumentPicker() {
    container.beginSafPickerGrace()
  }

  fun updateGeneratorOptions(options: PasswordOptions) {
    val normalized =
      if (options.hasAnyCharacterClass) options else options.copy(includeLowercase = true)
    transientState.update {
      it.copy(
        generatorOptions = normalized,
        generatedPassword = PasswordGenerator.generate(normalized),
      )
    }
  }

  fun regeneratePassword() {
    transientState.update {
      it.copy(generatedPassword = PasswordGenerator.generate(it.generatorOptions))
    }
  }

  fun setAutoLockTimeoutSeconds(seconds: Int) {
    viewModelScope.launch { repo.setAutoLockTimeoutSeconds(seconds) }
  }

  fun setClipboardTimeoutSeconds(seconds: Int) {
    viewModelScope.launch { repo.setClipboardTimeoutSeconds(seconds) }
  }

  fun setDynamicColorEnabled(enabled: Boolean) {
    viewModelScope.launch { repo.setDynamicColorEnabled(enabled) }
  }

  fun showError(message: String) {
    transientState.update { it.copy(authError = message) }
  }

  // --- Chrome / Brave CSV Import (SAF) ---

  fun inspectCsvImportUri(context: Context, uri: Uri) {
    viewModelScope.launch {
      transientState.update {
        it.copy(isBusy = true, busyMessage = "Reading CSV file…", statusMessage = null)
      }
      val previewResult =
        runCatching {
          val stream =
            context.contentResolver.openInputStream(uri)
              ?: throw IllegalStateException("Unable to open selected CSV document.")
          stream.use { input ->
            repo.previewChromeCsvImport(input).getOrThrow()
          }
        }
      transientState.value.csvImportPreview?.wipe()
      previewResult
        .onSuccess { preview ->
          if (preview.totalValidCount == 0) {
            preview.wipe()
            transientState.update {
              it.copy(
                isBusy = false,
                busyMessage = null,
                statusMessage =
                  if (preview.skippedInvalidCount > 0) {
                    "No valid credentials found (${preview.skippedInvalidCount} incomplete rows)."
                  } else {
                    "The selected CSV file contains no credentials."
                  },
              )
            }
          } else {
            transientState.update {
              it.copy(isBusy = false, busyMessage = null, csvImportPreview = preview)
            }
          }
        }
        .onFailure { err ->
          transientState.update {
            it.copy(
              isBusy = false,
              busyMessage = null,
              statusMessage = err.message ?: "Unable to parse CSV file.",
            )
          }
        }
    }
  }

  fun confirmCsvImport(strategy: CsvDuplicateStrategy) {
    val preview = transientState.value.csvImportPreview ?: return
    viewModelScope.launch {
      transientState.update {
        it.copy(
          isBusy = true,
          busyMessage = "Encrypting imported credentials…",
          csvImportPreview = null,
        )
      }
      val result = repo.commitChromeCsvImport(preview, strategy)
      transientState.update { state ->
        state.copy(
          isBusy = false,
          busyMessage = null,
          statusMessage =
            result.fold(
              onSuccess = { summary ->
                buildString {
                  append("CSV import: ${summary.importedNewCount} added")
                  if (summary.overwrittenCount > 0) append(", ${summary.overwrittenCount} updated")
                  if (summary.mergedDuplicatesCount > 0) {
                    append(", ${summary.mergedDuplicatesCount} CSV duplicate(s) merged")
                  }
                  if (summary.skippedDuplicatesCount > 0) {
                    append(", ${summary.skippedDuplicatesCount} duplicates skipped")
                  }
                  if (summary.skippedInvalidCount > 0) {
                    append(", ${summary.skippedInvalidCount} invalid skipped")
                  }
                  append('.')
                }
              },
              onFailure = { it.message ?: "CSV import failed." },
            ),
        )
      }
    }
  }

  fun dismissCsvImportPreview() {
    transientState.value.csvImportPreview?.wipe()
    transientState.update { it.copy(csvImportPreview = null) }
  }

  // --- Chrome / Brave CSV Export (Warning + Re-Auth + SAF) ---

  fun requestCsvExport() {
    transientState.update {
      it.copy(csvExportPhase = CsvExportPhase.WARNING, csvExportError = null)
    }
  }

  fun acknowledgeCsvExportWarning() {
    transientState.update {
      it.copy(csvExportPhase = CsvExportPhase.REAUTH, csvExportError = null)
    }
  }

  fun verifyCsvExportWithPassword(passwordChars: CharArray) {
    viewModelScope.launch {
      transientState.update {
        it.copy(isBusy = true, busyMessage = "Verifying Master Password…", csvExportError = null)
      }
      val result = repo.verifyMasterPasswordForReauth(passwordChars)
      transientState.update { state ->
        when (result) {
          UnlockResult.Success ->
            state.copy(
              isBusy = false,
              busyMessage = null,
              csvExportPhase = CsvExportPhase.READY_FOR_PICKER,
              csvExportError = null,
            )
          is UnlockResult.InvalidCredentials -> {
            val left =
              (UnlockRateLimiter.FREE_ATTEMPTS_BEFORE_LOCKOUT + 1 - result.failedAttempts)
                .coerceAtLeast(1)
            state.copy(
              isBusy = false,
              busyMessage = null,
              csvExportError = "Incorrect Master Password ($left attempt(s) before cooldown).",
            )
          }
          is UnlockResult.LockedOut ->
            state.copy(
              isBusy = false,
              busyMessage = null,
              csvExportError = "Too many attempts. Try again in ${result.remainingSeconds}s.",
            )
          is UnlockResult.Error ->
            state.copy(isBusy = false, busyMessage = null, csvExportError = result.message)
        }
      }
    }
  }

  fun verifyCsvExportWithBiometric(cipher: Cipher) {
    viewModelScope.launch {
      transientState.update {
        it.copy(isBusy = true, busyMessage = "Verifying identity…", csvExportError = null)
      }
      val result = repo.withEphemeralVaultKeyFromBiometric(cipher) { true }
      transientState.update { state ->
        when (result) {
          is com.keyguard.data.EphemeralResult.Success ->
            state.copy(
              isBusy = false,
              busyMessage = null,
              csvExportPhase = CsvExportPhase.READY_FOR_PICKER,
              csvExportError = null,
            )
          is com.keyguard.data.EphemeralResult.InvalidCredentials ->
            state.copy(
              isBusy = false,
              busyMessage = null,
              csvExportError = "Biometric verification failed.",
            )
          is com.keyguard.data.EphemeralResult.LockedOut ->
            state.copy(
              isBusy = false,
              busyMessage = null,
              csvExportError = "Too many attempts. Wait ${result.remainingSeconds}s.",
            )
          is com.keyguard.data.EphemeralResult.Error ->
            state.copy(isBusy = false, busyMessage = null, csvExportError = result.message)
        }
      }
    }
  }

  fun setCsvExportError(message: String) {
    transientState.update { it.copy(csvExportError = message) }
  }

  fun clearCsvExportError() {
    transientState.update { it.copy(csvExportError = null) }
  }

  fun completeCsvExportToUri(context: Context, uri: Uri) {
    viewModelScope.launch {
      transientState.update {
        it.copy(
          isBusy = true,
          busyMessage = "Writing Chrome/Brave CSV…",
          csvExportPhase = CsvExportPhase.IDLE,
        )
      }
      val exportResult =
        runCatching {
          val stream =
            context.contentResolver.openOutputStream(uri, "wt")
              ?: throw IllegalStateException("Unable to open destination CSV file.")
          stream.use { out ->
            repo.exportChromeCsv(out).getOrThrow()
          }
        }
      transientState.update { state ->
        state.copy(
          isBusy = false,
          busyMessage = null,
          csvExportPhase = CsvExportPhase.IDLE,
          statusMessage =
            exportResult.fold(
              onSuccess = { count -> "Exported $count credential(s) to plaintext CSV." },
              onFailure = { it.message ?: "CSV export failed." },
            ),
        )
      }
    }
  }

  fun cancelCsvExport() {
    transientState.update {
      it.copy(csvExportPhase = CsvExportPhase.IDLE, csvExportError = null)
    }
  }

  override fun onCleared() {
    transientState.value.csvImportPreview?.wipe()
    super.onCleared()
  }
}

class VaultViewModelFactory(
  private val container: KeyGuardContainer,
) : ViewModelProvider.Factory {
  @Suppress("UNCHECKED_CAST")
  override fun <T : ViewModel> create(modelClass: Class<T>): T {
    if (modelClass.isAssignableFrom(VaultViewModel::class.java)) {
      return VaultViewModel(container) as T
    }
    throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
  }
}
