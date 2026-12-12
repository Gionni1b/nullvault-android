package com.keyguard.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.keyguard.data.AutofillMatchingPolicy
import com.keyguard.data.EphemeralResult
import com.keyguard.data.KeyGuardGraph
import com.keyguard.data.VaultEntry
import com.keyguard.data.VaultHeaderState
import com.keyguard.security.BiometricKeyInvalidatedException
import com.keyguard.security.UnlockRateLimiter
import javax.crypto.Cipher
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Single-use Autofill unlock & credential picker / save confirmation activity.
 * Enforces FLAG_SECURE and unwraps VaultKey strictly for the duration of a single
 * onFillRequest or onSaveRequest transaction, immediately zeroing the key afterward
 * without leaving the main vault unlocked in the background.
 */
class AutofillUnlockActivity : FragmentActivity() {

  companion object {
    const val EXTRA_MODE = "keyguard_autofill_mode"
    const val MODE_FILL = "fill"
    const val MODE_SAVE = "save"
    const val EXTRA_SAVE_TOKEN = "keyguard_save_token"
  }

  private var saveToken: String? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.setFlags(
      WindowManager.LayoutParams.FLAG_SECURE,
      WindowManager.LayoutParams.FLAG_SECURE,
    )
    window.decorView.filterTouchesWhenObscured = true

    val mode = intent.getStringExtra(EXTRA_MODE) ?: MODE_FILL
    val structure: AssistStructure? =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        intent.getParcelableExtra(
          AutofillManager.EXTRA_ASSIST_STRUCTURE,
          AssistStructure::class.java,
        )
      } else {
        @Suppress("DEPRECATION")
        intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
      }

    val parsedRequest = structure?.let { AssistStructureParser.parse(it) }
    saveToken = intent.getStringExtra(EXTRA_SAVE_TOKEN)
    val saveMetadata = PendingAutofillSaveStore.peekMetadata(saveToken)

    setContent {
      val container = remember { KeyGuardGraph.get(applicationContext) }
      var header by remember { mutableStateOf<VaultHeaderState?>(null) }

      LaunchedEffect(Unit) {
        header = container.vaultRepository.getHeader()
      }

      val darkTheme = isSystemInDarkTheme()
      val context = LocalContext.current
      val useDynamic = header?.dynamicColorEnabled ?: false
      val colorScheme =
        if (useDynamic && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
          if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        } else if (darkTheme) {
          darkColorScheme(
            primary = Color(0xFF10B981),
            onPrimary = Color(0xFF0F1419),
            primaryContainer = Color(0xFF064E3B),
            onPrimaryContainer = Color(0xFFD1FAE5),
            secondary = Color(0xFF34D399),
            onSecondary = Color(0xFF0F1419),
            background = Color(0xFF0F1419),
            onBackground = Color(0xFFF8FAFC),
            surface = Color(0xFF171E26),
            onSurface = Color(0xFFF8FAFC),
            surfaceVariant = Color(0xFF26303D),
            onSurfaceVariant = Color(0xFF94A3B8),
            outline = Color(0xFF26303D),
            error = Color(0xFFEF4444),
          )
        } else {
          lightColorScheme(
            primary = Color(0xFF10B981),
            onPrimary = Color(0xFF0F1419),
            primaryContainer = Color(0xFFD1FAE5),
            onPrimaryContainer = Color(0xFF064E3B),
            secondary = Color(0xFF059669),
            onSecondary = Color.White,
            background = Color(0xFFF8FAFC),
            onBackground = Color(0xFF0F1419),
            surface = Color.White,
            onSurface = Color(0xFF0F1419),
            surfaceVariant = Color(0xFFF1F5F9),
            onSurfaceVariant = Color(0xFF475569),
            outline = Color(0xFFCBD5E1),
            error = Color(0xFFEF4444),
          )
        }

      MaterialTheme(colorScheme = colorScheme) {
        AutofillUnlockScreen(
          activity = this,
          initialHeader = header,
          mode = mode,
          parsedRequest = parsedRequest,
          saveToken = saveToken,
          saveMetadata = saveMetadata,
          onCancel = {
            PendingAutofillSaveStore.discard(saveToken)
            setResult(Activity.RESULT_CANCELED)
            finish()
          },
          onCompleteFill = { entry ->
            try {
              if (parsedRequest != null) {
                val response =
                  AutofillResponseFactory.buildFillResponse(
                    context = applicationContext,
                    parsed = parsedRequest,
                    entries = listOf(entry),
                  )
                val resultIntent =
                  Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response)
                setResult(Activity.RESULT_OK, resultIntent)
              } else {
                setResult(Activity.RESULT_CANCELED)
              }
            } finally {
              entry.wipePassword()
            }
            finish()
          },
          onCompleteSave = {
            PendingAutofillSaveStore.discard(saveToken)
            setResult(Activity.RESULT_OK)
            finish()
          },
        )
      }
    }
  }

  override fun onDestroy() {
    if (isFinishing) {
      PendingAutofillSaveStore.discard(saveToken)
    }
    super.onDestroy()
  }
}

@Composable
private fun AutofillUnlockScreen(
  activity: FragmentActivity,
  initialHeader: VaultHeaderState?,
  mode: String,
  parsedRequest: ParsedAutofillRequest?,
  saveToken: String?,
  saveMetadata: PendingSaveMetadata?,
  onCancel: () -> Unit,
  onCompleteFill: (VaultEntry) -> Unit,
  onCompleteSave: () -> Unit,
) {
  val container = remember { KeyGuardGraph.get(activity.applicationContext) }
  val repo = container.vaultRepository
  val biometricManager = container.biometricManager
  val scope = rememberCoroutineScope()

  var header by remember { mutableStateOf(initialHeader) }
  var initialBiometricTriggered by remember { mutableStateOf(false) }
  var passwordInput by remember { mutableStateOf("") }
  var passwordVisible by remember { mutableStateOf(false) }
  var isDeriving by remember { mutableStateOf(false) }
  var errorMessage by remember { mutableStateOf<String?>(null) }
  var cooldownRemaining by remember { mutableIntStateOf(0) }
  var pickerEntries by remember { mutableStateOf<List<VaultEntry>?>(null) }
  var showingAllEntries by remember { mutableStateOf(false) }
  var browseAllRequested by remember { mutableStateOf(false) }

  fun wipeCachedPickerEntries() {
    pickerEntries?.forEach { it.wipePassword() }
    pickerEntries = null
  }

  DisposableEffect(Unit) {
    onDispose { wipeCachedPickerEntries() }
  }

  LaunchedEffect(
    header?.lockoutUntilEpochMillis,
    header?.lockoutUntilElapsedMillis,
    header?.lockoutBootCount,
  ) {
    val currentHeader = header
    if (currentHeader == null || (currentHeader.lockoutUntilEpochMillis <= 0L && currentHeader.lockoutUntilElapsedMillis <= 0L)) {
      cooldownRemaining = 0
      return@LaunchedEffect
    }
    while (true) {
      val rem = repo.remainingCooldownSeconds(currentHeader)
      cooldownRemaining = rem
      if (rem <= 0) break
      delay(500L)
    }
  }

  suspend fun handleEphemeralFillResult(
    result: EphemeralResult<List<VaultEntry>>,
    isBrowseAll: Boolean,
  ) {
    when (result) {
      is EphemeralResult.Success -> {
        val entries = result.value
        if (entries.size == 1 && !isBrowseAll) {
          onCompleteFill(entries.first())
        } else {
          showingAllEntries = isBrowseAll
          pickerEntries = entries
        }
      }
      is EphemeralResult.InvalidCredentials -> {
        header = repo.getHeader()
        val left = (UnlockRateLimiter.FREE_ATTEMPTS_BEFORE_LOCKOUT + 1 - result.failedAttempts).coerceAtLeast(1)
        errorMessage = "Incorrect Master Password ($left attempt(s) before temporary cooldown)."
      }
      is EphemeralResult.LockedOut -> {
        header = repo.getHeader()
        cooldownRemaining = result.remainingSeconds
        errorMessage = "Too many incorrect attempts. Try again in ${result.remainingSeconds}s."
      }
      is EphemeralResult.Error -> {
        errorMessage = result.message
      }
    }
  }

  suspend fun handleEphemeralSaveResult(result: EphemeralResult<Unit>) {
    when (result) {
      is EphemeralResult.Success -> onCompleteSave()
      is EphemeralResult.InvalidCredentials -> {
        header = repo.getHeader()
        val left =
          (UnlockRateLimiter.FREE_ATTEMPTS_BEFORE_LOCKOUT + 1 - result.failedAttempts)
            .coerceAtLeast(1)
        errorMessage = "Incorrect Master Password ($left attempt(s) before temporary cooldown)."
      }
      is EphemeralResult.LockedOut -> {
        header = repo.getHeader()
        cooldownRemaining = result.remainingSeconds
        errorMessage = "Too many incorrect attempts. Try again in ${result.remainingSeconds}s."
      }
      is EphemeralResult.Error -> errorMessage = result.message
    }
  }

  fun launchBiometricPrompt(currentHeader: VaultHeaderState) {
    if (currentHeader.isIntegrityTampered) {
      errorMessage = "Vault header integrity check failed. Unlock with Master Password."
      return
    }
    val bioWrapped = currentHeader.biometricWrappedVaultKey ?: return
    val cipher: Cipher =
      try {
        biometricManager.prepareDecryptCipher(bioWrapped.iv)
      } catch (e: BiometricKeyInvalidatedException) {
        scope.launch {
          repo.disableBiometricUnlock()
          header = repo.getHeader()
        }
        errorMessage = e.message
        return
      } catch (e: Exception) {
        errorMessage = e.message ?: "Unable to start biometric unlock."
        return
      }

    val trustedReqDomain =
      AutofillMatchingPolicy.trustedWebDomain(
        packageName = parsedRequest?.packageName,
        webDomain = parsedRequest?.webDomain,
        browserTrustOverride = { pkg ->
          AutofillMatchingPolicy.isVerifiedBrowserOnDevice(activity.applicationContext, pkg)
        },
      )

    biometricManager.authenticate(
      activity = activity,
      title =
        when {
          mode == AutofillUnlockActivity.MODE_SAVE -> "Confirm Save to NullVault"
          browseAllRequested -> "Browse All NullVault Entries"
          else -> "Unlock NullVault Autofill"
        },
      subtitle =
        when {
          mode == AutofillUnlockActivity.MODE_SAVE -> saveMetadata?.target ?: "Saved Login"
          browseAllRequested -> "Verify identity to list all vault credentials"
          else -> trustedReqDomain ?: parsedRequest?.packageName ?: "Autofill request"
        },
      negativeButtonText = "Use Master Password",
      cipher = cipher,
      onSuccess = { authedCipher ->
        scope.launch {
          isDeriving = true
          errorMessage = null
          if (mode == AutofillUnlockActivity.MODE_SAVE) {
            val payload = PendingAutofillSaveStore.consume(saveToken)
            if (payload == null) {
              isDeriving = false
              errorMessage = "Save session expired. Submit the form again to save."
              return@launch
            }
            val savePwChars = payload.passwordSecret.copyChars()
            val result =
              try {
                repo.withEphemeralVaultKeyFromBiometric(authedCipher) { session ->
                  session.saveOrUpdateCredential(
                    title = payload.title,
                    packageOrDomain = payload.target,
                    username = payload.username,
                    passwordChars = savePwChars,
                  )
                }
              } finally {
                com.keyguard.security.AesGcmCipher.wipe(savePwChars)
                payload.close()
              }
            isDeriving = false
            handleEphemeralSaveResult(result)
          } else {
            val wantBrowseAll = browseAllRequested
            val result =
              repo.withEphemeralVaultKeyFromBiometric(authedCipher) { session ->
                if (wantBrowseAll) {
                  session.listAllEntries()
                } else {
                  session.listMatchingEntries(
                    packageName = parsedRequest?.packageName,
                    webDomain = parsedRequest?.webDomain,
                  )
                }
              }
            isDeriving = false
            handleEphemeralFillResult(result, isBrowseAll = wantBrowseAll)
          }
        }
      },
      onInvalidated = {
        scope.launch {
          repo.disableBiometricUnlock()
          header = repo.getHeader()
        }
        errorMessage = "Device biometrics changed. Please unlock with your Master Password."
      },
      onError = { msg -> errorMessage = msg },
      onCancelled = {},
    )
  }

  fun submitMasterPassword() {
    if (passwordInput.isEmpty() || isDeriving || cooldownRemaining > 0) return
    val passwordChars = passwordInput.toCharArray()
    passwordInput = ""
    scope.launch {
      isDeriving = true
      errorMessage = null
      if (mode == AutofillUnlockActivity.MODE_SAVE) {
        val payload = PendingAutofillSaveStore.consume(saveToken)
        if (payload == null) {
          com.keyguard.security.AesGcmCipher.wipe(passwordChars)
          isDeriving = false
          errorMessage = "Save session expired. Submit the form again to save."
          return@launch
        }
        val savePwChars = payload.passwordSecret.copyChars()
        val result =
          try {
            repo.withEphemeralVaultKeyFromMasterPassword(passwordChars) { session ->
              session.saveOrUpdateCredential(
                title = payload.title,
                packageOrDomain = payload.target,
                username = payload.username,
                passwordChars = savePwChars,
              )
            }
          } finally {
            com.keyguard.security.AesGcmCipher.wipe(savePwChars)
            payload.close()
          }
        isDeriving = false
        handleEphemeralSaveResult(result)
      } else {
        val wantBrowseAll = browseAllRequested
        val result =
          repo.withEphemeralVaultKeyFromMasterPassword(passwordChars) { session ->
            if (wantBrowseAll) {
              session.listAllEntries()
            } else {
              session.listMatchingEntries(
                packageName = parsedRequest?.packageName,
                webDomain = parsedRequest?.webDomain,
              )
            }
          }
        isDeriving = false
        handleEphemeralFillResult(result, isBrowseAll = wantBrowseAll)
      }
    }
  }

  fun requestBrowseAllEntries() {
    wipeCachedPickerEntries()
    showingAllEntries = false
    browseAllRequested = true
    errorMessage = null
    val currentHeader = header
    if (currentHeader?.biometricEnabled == true && !currentHeader.isIntegrityTampered &&
      biometricManager.isStrongBiometricAvailable(activity)
    ) {
      launchBiometricPrompt(currentHeader)
    }
  }

  LaunchedEffect(Unit) {
    repo.headerFlow.collect { loaded ->
      header = loaded
      if (!initialBiometricTriggered) {
        initialBiometricTriggered = true
        if (loaded.biometricEnabled && !loaded.isIntegrityTampered && biometricManager.isStrongBiometricAvailable(activity)) {
          launchBiometricPrompt(loaded)
        }
      }
    }
  }

  val trustedDomain =
    AutofillMatchingPolicy.trustedWebDomain(
      packageName = parsedRequest?.packageName,
      webDomain = parsedRequest?.webDomain,
      browserTrustOverride = { pkg ->
        AutofillMatchingPolicy.isVerifiedBrowserOnDevice(activity.applicationContext, pkg)
      },
    )
  val displayTarget =
    trustedDomain
      ?: parsedRequest?.packageName
      ?: "Single-use autofill unlock"

  Box(
    modifier =
      Modifier
        .fillMaxSize()
        .background(Color.Black.copy(alpha = 0.55f))
        .padding(16.dp),
    contentAlignment = Alignment.Center,
  ) {
    Card(
      modifier = Modifier.fillMaxWidth().widthIn(max = 480.dp),
      shape = RoundedCornerShape(24.dp),
      colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
      elevation = CardDefaults.cardElevation(defaultElevation = 8.dp),
    ) {
      Column(
        modifier = Modifier.padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
          Surface(
            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
            shape = RoundedCornerShape(12.dp),
          ) {
            Icon(
              imageVector = Icons.Default.Lock,
              contentDescription = "NullVault Autofill Lock",
              tint = MaterialTheme.colorScheme.primary,
              modifier = Modifier.padding(10.dp).size(24.dp),
            )
          }
          Column(modifier = Modifier.weight(1f)) {
            Text(
              text =
                when {
                  pickerEntries != null -> "Select Credential"
                  mode == AutofillUnlockActivity.MODE_SAVE -> "Save Login to NullVault"
                  browseAllRequested -> "Browse All Entries"
                  else -> "NullVault Autofill"
                },
              style = MaterialTheme.typography.titleMedium,
              fontWeight = FontWeight.SemiBold,
            )
            Text(
              text =
                when {
                  mode == AutofillUnlockActivity.MODE_SAVE -> {
                    val targetText = saveMetadata?.target ?: "Saved Login"
                    val userText = saveMetadata?.username?.ifBlank { "Password only" } ?: "Pending save"
                    "$targetText • $userText"
                  }
                  pickerEntries == null && browseAllRequested ->
                    "Authorize single-use access to list all credentials"
                  else -> displayTarget
                },
              style =
                MaterialTheme.typography.bodySmall.copy(
                  fontFamily = FontFamily.Monospace,
                  fontWeight = FontWeight.Medium,
                  fontFeatureSettings = "tnum",
                ),
              color = MaterialTheme.colorScheme.onSurfaceVariant,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
          }
        }

        if (header?.isIntegrityTampered == true) {
          Surface(
            color = MaterialTheme.colorScheme.error.copy(alpha = 0.14f),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Row(
              modifier = Modifier.padding(12.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(
                imageVector = Icons.Default.Warning,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
              )
              Text(
                text = "Header integrity check failed. Enter Master Password to restore security state.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
              )
            }
          }
        }

        if (pickerEntries != null) {
          val listToShow = pickerEntries.orEmpty()
          if (listToShow.isEmpty()) {
            Text(
              text =
                if (showingAllEntries) {
                  "Your vault contains no credentials yet."
                } else {
                  "No matching credentials found for $displayTarget."
                },
              style = MaterialTheme.typography.bodyMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (!showingAllEntries) {
              OutlinedButton(
                onClick = { requestBrowseAllEntries() },
                modifier = Modifier.fillMaxWidth().testTag("autofill_show_all_button"),
              ) {
                Text("Browse All Vault Entries")
              }
            }
          } else {
            LazyColumn(
              modifier = Modifier.fillMaxWidth().heightIn(max = 280.dp),
              verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              items(listToShow, key = { it.id }) { entry ->
                val isSubdomain =
                  trustedDomain != null &&
                    AutofillMatchingPolicy.isSubdomainMatch(entry.packageOrDomain, trustedDomain)
                val baseUser = entry.username.ifBlank { entry.packageOrDomain }
                val pickerSubtitle =
                  if (isSubdomain) {
                    val rootDomain = AutofillMatchingPolicy.normalizeDomain(entry.packageOrDomain) ?: entry.packageOrDomain
                    "$baseUser • Subdomain match ($rootDomain)"
                  } else {
                    baseUser
                  }
                Surface(
                  modifier =
                    Modifier
                      .fillMaxWidth()
                      .clickable {
                        listToShow.forEach { other ->
                          if (other.id != entry.id) other.wipePassword()
                        }
                        onCompleteFill(entry)
                      }
                      .testTag("autofill_pick_${entry.id}"),
                  shape = RoundedCornerShape(14.dp),
                  tonalElevation = 2.dp,
                ) {
                  Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                  ) {
                    Icon(
                      imageVector = Icons.Default.Key,
                      contentDescription = null,
                      tint = MaterialTheme.colorScheme.primary,
                    )
                    Column(modifier = Modifier.weight(1f)) {
                      Text(
                        text = entry.title.ifBlank { entry.packageOrDomain },
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                      )
                      Text(
                        text = pickerSubtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                      )
                    }
                  }
                }
              }
            }
            if (!showingAllEntries) {
              TextButton(
                onClick = { requestBrowseAllEntries() },
                modifier = Modifier.align(Alignment.End).testTag("autofill_show_all_button"),
              ) {
                Text("Browse all vault entries")
              }
            }
          }

          HorizontalDivider()
          Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = {
              wipeCachedPickerEntries()
              onCancel()
            }) {
              Text("Cancel")
            }
          }
        } else {
          OutlinedTextField(
            value = passwordInput,
            onValueChange = {
              passwordInput = it
              errorMessage = null
            },
            label = { Text("Master Password") },
            singleLine = true,
            enabled = !isDeriving && cooldownRemaining == 0,
            visualTransformation =
              if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
              IconButton(onClick = { passwordVisible = !passwordVisible }) {
                Icon(
                  imageVector =
                    if (passwordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                  contentDescription = if (passwordVisible) "Hide password" else "Show password",
                )
              }
            },
            keyboardOptions =
              KeyboardOptions(
                keyboardType = KeyboardType.Password,
                imeAction = ImeAction.Done,
              ),
            keyboardActions = KeyboardActions(onDone = { submitMasterPassword() }),
            modifier = Modifier.fillMaxWidth().testTag("autofill_master_password_input"),
          )

          val effectiveError =
            if (cooldownRemaining > 0) {
              "Rate limit active. Try again in ${cooldownRemaining}s."
            } else {
              errorMessage
            }

          if (effectiveError != null) {
            Text(
              text = effectiveError,
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.error,
              modifier = Modifier.testTag("autofill_error_text"),
            )
          }

          Text(
            text = "NullVault unlocks strictly for this single autofill request and wipes keys immediately after.",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            TextButton(onClick = onCancel, enabled = !isDeriving) {
              Text("Cancel")
            }
            Spacer(modifier = Modifier.weight(1f))
            val currentHeader = header
            if (currentHeader?.biometricEnabled == true && !currentHeader.isIntegrityTampered) {
              IconButton(
                onClick = { launchBiometricPrompt(currentHeader) },
                enabled = !isDeriving,
                modifier = Modifier.testTag("autofill_biometric_button"),
              ) {
                Icon(
                  imageVector = Icons.Default.Fingerprint,
                  contentDescription = "Unlock with biometrics",
                  tint = MaterialTheme.colorScheme.primary,
                )
              }
            }
            Button(
              onClick = { submitMasterPassword() },
              enabled = !isDeriving && cooldownRemaining == 0 && passwordInput.isNotEmpty(),
              colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
              modifier = Modifier.testTag("autofill_unlock_button"),
            ) {
              if (isDeriving) {
                CircularProgressIndicator(
                  modifier = Modifier.size(18.dp),
                  strokeWidth = 2.dp,
                  color = MaterialTheme.colorScheme.onPrimary,
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text("Unlocking…")
              } else if (cooldownRemaining > 0) {
                Text("Wait ${cooldownRemaining}s")
              } else {
                Text(if (mode == AutofillUnlockActivity.MODE_SAVE) "Unlock & Save" else "Unlock")
              }
            }
          }
        }
      }
    }
  }
}
