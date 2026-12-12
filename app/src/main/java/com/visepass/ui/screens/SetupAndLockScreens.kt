package com.visepass.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.visepass.ui.VaultUiState
import com.visepass.ui.theme.CrispAlabaster
import com.visepass.ui.theme.DeepSlate
import com.visepass.ui.theme.HairlineSlate
import com.visepass.ui.theme.VisePassMonoTextStyle
import com.visepass.ui.theme.PrecisionEmerald
import com.visepass.ui.theme.SecurityDanger
import com.visepass.ui.theme.SecurityWarning
import com.visepass.security.Argon2idKeyDerivationEngine
import com.visepass.security.PasswordGenerator
import com.visepass.security.PasswordOptions
import com.visepass.security.PasswordStrengthLevel

@Composable
fun SetupVaultScreen(
  uiState: VaultUiState,
  onCreateVault: (CharArray) -> Unit,
  onClearError: () -> Unit,
) {
  var password by remember { mutableStateOf("") }
  var confirmPassword by remember { mutableStateOf("") }
  var showPassword by rememberSaveable { mutableStateOf(false) }
  var localError by remember { mutableStateOf<String?>(null) }
  var showSecurityInfo by remember { mutableStateOf(false) }

  val nativeArgon2Available = remember { Argon2idKeyDerivationEngine.isNativeArgon2Available() }
  val activeKdfLabel = if (nativeArgon2Available) "Argon2id" else "PBKDF2-SHA256"

  BackHandler(enabled = uiState.isBusy) {
    // Keep KDF initialization protected while deriving keys.
  }

  val strength =
    remember(password) {
      val chars = password.toCharArray()
      PasswordGenerator.estimateStrength(chars).also { chars.fill('\u0000') }
    }

  fun submit() {
    if (uiState.isBusy) return
    when {
      password.length < 8 -> localError = "Master Password must be at least 8 characters."
      password != confirmPassword -> localError = "Passwords do not match."
      else -> {
        localError = null
        val chars = password.toCharArray()
        password = ""
        confirmPassword = ""
        onCreateVault(chars)
      }
    }
  }

  AuthBackdrop {
    Column(
      modifier =
        Modifier
          .fillMaxWidth()
          .widthIn(max = 520.dp)
          .verticalScroll(rememberScrollState())
          .padding(horizontal = 24.dp, vertical = 24.dp),
      horizontalAlignment = Alignment.CenterHorizontally,
      verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
      ShieldEmblemHeader(
        title = "Create Your Vault",
        subtitle = "Your passwords stay encrypted on this device.",
      )

      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
      ) {
        Surface(
          color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
          shape = RoundedCornerShape(50),
        ) {
          Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Icon(
              imageVector = Icons.Default.WifiOff,
              contentDescription = null,
              modifier = Modifier.size(16.dp),
              tint = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            Text(
              text = "Offline • $activeKdfLabel",
              style = MaterialTheme.typography.labelMedium,
              color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
          }
        }
        IconButton(
          onClick = { showSecurityInfo = true },
          modifier = Modifier.testTag("setup_security_info_button"),
        ) {
          Icon(
            imageVector = Icons.Outlined.Info,
            contentDescription = "Offline security details",
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      }

      Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
      ) {
        Column(
          modifier = Modifier.padding(20.dp),
          verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
          OutlinedTextField(
            value = password,
            onValueChange = {
              password = it
              localError = null
              onClearError()
            },
            label = { Text("Master Password") },
            singleLine = true,
            enabled = !uiState.isBusy,
            visualTransformation =
              if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
              IconButton(onClick = { showPassword = !showPassword }) {
                Icon(
                  imageVector =
                    if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                  contentDescription = if (showPassword) "Hide password" else "Show password",
                )
              }
            },
            keyboardOptions =
              KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next),
            modifier = Modifier.fillMaxWidth().testTag("setup_master_password_input"),
          )

          if (password.isNotEmpty()) {
            val strengthColor =
              when (strength.level) {
                PasswordStrengthLevel.WEAK -> SecurityDanger
                PasswordStrengthLevel.FAIR -> SecurityWarning
                PasswordStrengthLevel.STRONG -> MaterialTheme.colorScheme.secondary
                PasswordStrengthLevel.EXCELLENT -> MaterialTheme.colorScheme.primary
              }
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
              LinearProgressIndicator(
                progress = { strength.progress },
                color = strengthColor,
                trackColor = MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.fillMaxWidth().height(6.dp),
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
              ) {
                Text(
                  text = "Strength: ${strength.level.label}",
                  style = MaterialTheme.typography.labelSmall,
                  color = strengthColor,
                )
                Text(
                  text = "${strength.entropyBits.toInt()} bits",
                  style = MaterialTheme.typography.labelSmall.merge(VisePassMonoTextStyle),
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }
          }

          OutlinedTextField(
            value = confirmPassword,
            onValueChange = {
              confirmPassword = it
              localError = null
            },
            label = { Text("Confirm Master Password") },
            singleLine = true,
            enabled = !uiState.isBusy,
            visualTransformation =
              if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
            keyboardOptions =
              KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { submit() }),
            modifier = Modifier.fillMaxWidth().testTag("setup_confirm_password_input"),
          )

          TextButton(
            onClick = {
              val generated =
                PasswordGenerator.generate(
                  PasswordOptions(length = 20, excludeAmbiguous = true),
                )
              password = generated
              confirmPassword = generated
              showPassword = true
              localError = null
            },
            enabled = !uiState.isBusy,
            modifier = Modifier.align(Alignment.End).testTag("setup_suggest_password_button"),
          ) {
            Icon(
              imageVector = Icons.Default.AutoAwesome,
              contentDescription = null,
              modifier = Modifier.size(16.dp),
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text("Generate Strong Password")
          }

          val displayError = localError ?: uiState.authError
          AnimatedVisibility(visible = displayError != null) {
            Text(
              text = displayError.orEmpty(),
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.error,
            )
          }

          Button(
            onClick = { submit() },
            enabled = !uiState.isBusy && password.isNotEmpty() && confirmPassword.isNotEmpty(),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().height(52.dp).testTag("setup_create_vault_button"),
          ) {
            if (uiState.isBusy) {
              CircularProgressIndicator(
                modifier = Modifier.size(18.dp),
                strokeWidth = 2.dp,
                color = MaterialTheme.colorScheme.onPrimary,
              )
              Spacer(modifier = Modifier.width(10.dp))
              Text(uiState.busyMessage ?: "Creating vault…")
            } else {
              Text("Create Vault")
            }
          }
        }
      }

      Text(
        text = "VisePass has no cloud recovery. If you forget your Master Password, your data cannot be recovered.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
      )
    }
  }

  if (showSecurityInfo) {
    SecurityInfoDialog(
      topic = SecurityInfoTopic.VAULT_SECURITY,
      onDismiss = { showSecurityInfo = false },
    )
  }
}

@Composable
fun LockVaultScreen(
  uiState: VaultUiState,
  onUnlockWithPassword: (CharArray) -> Unit,
  onTriggerBiometric: () -> Unit,
  onClearError: () -> Unit,
  onDismissNotice: () -> Unit,
) {
  var password by remember { mutableStateOf("") }
  var showPassword by rememberSaveable { mutableStateOf(false) }

  val isTampered = uiState.headerState.isIntegrityTampered
  val cooldownSeconds = uiState.cooldownRemainingSeconds
  val isLockedOut = cooldownSeconds > 0

  val canUseBiometrics =
    !isTampered &&
      uiState.headerState.biometricEnabled &&
      uiState.keystoreStatus.biometricAvailable &&
      !uiState.keystoreStatus.keyInvalidated

  var autoPromptTriggered by rememberSaveable { mutableStateOf(false) }
  LaunchedEffect(canUseBiometrics) {
    if (canUseBiometrics && !autoPromptTriggered) {
      autoPromptTriggered = true
      onTriggerBiometric()
    }
  }

  fun submit() {
    if (password.isEmpty() || uiState.isBusy || isLockedOut) return
    val chars = password.toCharArray()
    password = ""
    onUnlockWithPassword(chars)
  }

  AuthBackdrop {
    Column(
      modifier =
        Modifier
          .fillMaxWidth()
          .widthIn(max = 480.dp)
          .verticalScroll(rememberScrollState())
          .padding(horizontal = 24.dp, vertical = 24.dp),
      horizontalAlignment = Alignment.CenterHorizontally,
      verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
      ShieldEmblemHeader(
        title = "Unlock VisePass",
        subtitle = "Enter your Master Password to access your vault.",
      )

      AnimatedVisibility(visible = isTampered) {
        Surface(
          color = MaterialTheme.colorScheme.error.copy(alpha = 0.14f),
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier.fillMaxWidth().testTag("lock_integrity_tamper_banner"),
        ) {
          Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Icon(
              imageVector = Icons.Default.Warning,
              contentDescription = "Integrity alert",
              tint = MaterialTheme.colorScheme.error,
            )
            Column(modifier = Modifier.weight(1f)) {
              Text(
                text = "Vault Settings Reset",
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.error,
              )
              Text(
                text = "Stored security preferences failed verification. Unlock with your Master Password to restore defaults.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
          }
        }
      }

      AnimatedVisibility(visible = uiState.biometricInvalidatedNotice != null) {
        Surface(
          color = SecurityWarning.copy(alpha = 0.16f),
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Icon(
              imageVector = Icons.Default.Warning,
              contentDescription = "Biometrics invalidated",
              tint = SecurityWarning,
            )
            Column(modifier = Modifier.weight(1f)) {
              Text(
                text = "Biometrics Changed",
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
              )
              Text(
                text = uiState.biometricInvalidatedNotice.orEmpty(),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
            TextButton(onClick = onDismissNotice) { Text("OK") }
          }
        }
      }

      AnimatedVisibility(visible = isLockedOut) {
        Surface(
          color = MaterialTheme.colorScheme.error.copy(alpha = 0.14f),
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier.fillMaxWidth().testTag("lock_cooldown_banner"),
        ) {
          Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Icon(
              imageVector = Icons.Default.Timer,
              contentDescription = "Rate limit countdown",
              tint = MaterialTheme.colorScheme.error,
            )
            Text(
              text = "Too many failed attempts. Try again in ${cooldownSeconds}s.",
              style = MaterialTheme.typography.bodySmall.merge(VisePassMonoTextStyle),
              color = MaterialTheme.colorScheme.error,
              modifier = Modifier.weight(1f),
            )
          }
        }
      }

      Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
      ) {
        Column(
          modifier = Modifier.padding(20.dp),
          verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
          OutlinedTextField(
            value = password,
            onValueChange = {
              password = it
              onClearError()
            },
            label = { Text("Master Password") },
            singleLine = true,
            enabled = !uiState.isBusy && !isLockedOut,
            visualTransformation =
              if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
              IconButton(onClick = { showPassword = !showPassword }) {
                Icon(
                  imageVector =
                    if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                  contentDescription = if (showPassword) "Hide password" else "Show password",
                )
              }
            },
            keyboardOptions =
              KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { submit() }),
            modifier = Modifier.fillMaxWidth().testTag("lock_master_password_input"),
          )

          AnimatedVisibility(visible = uiState.authError != null && !isLockedOut) {
            Text(
              text = uiState.authError.orEmpty(),
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.error,
            )
          }

          Button(
            onClick = { submit() },
            enabled = !uiState.isBusy && !isLockedOut && password.isNotEmpty(),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().height(52.dp).testTag("lock_unlock_button"),
          ) {
            if (uiState.isBusy) {
              CircularProgressIndicator(
                modifier = Modifier.size(18.dp),
                strokeWidth = 2.dp,
                color = MaterialTheme.colorScheme.onPrimary,
              )
              Spacer(modifier = Modifier.width(10.dp))
              Text(uiState.busyMessage ?: "Unlocking…")
            } else if (isLockedOut) {
              Icon(
                imageVector = Icons.Default.Timer,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
              )
              Spacer(modifier = Modifier.width(8.dp))
              Text(
                text = "Retry in ${cooldownSeconds}s",
                style = MaterialTheme.typography.labelLarge.merge(VisePassMonoTextStyle),
              )
            } else {
              Icon(
                imageVector = Icons.Default.Lock,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
              )
              Spacer(modifier = Modifier.width(8.dp))
              Text("Unlock Vault")
            }
          }

          if (uiState.headerState.biometricEnabled && !isTampered) {
            OutlinedButton(
              onClick = onTriggerBiometric,
              enabled = !uiState.isBusy,
              shape = RoundedCornerShape(14.dp),
              modifier = Modifier.fillMaxWidth().height(50.dp).testTag("lock_biometric_button"),
            ) {
              Icon(
                imageVector = Icons.Default.Fingerprint,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
              )
              Spacer(modifier = Modifier.width(8.dp))
              Text("Unlock with Fingerprint")
            }
          }
        }
      }
    }
  }
}

@Composable
private fun AuthBackdrop(content: @Composable () -> Unit) {
  val primaryGlow = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
  val secondaryGlow = MaterialTheme.colorScheme.secondary.copy(alpha = 0.08f)
  Box(
    modifier =
      Modifier
        .fillMaxSize()
        .systemBarsPadding()
        .imePadding(),
    contentAlignment = Alignment.Center,
  ) {
    Canvas(modifier = Modifier.fillMaxSize()) {
      drawCircle(
        brush =
          Brush.radialGradient(
            colors = listOf(primaryGlow, primaryGlow.copy(alpha = 0f)),
            center = Offset(size.width * 0.5f, size.height * 0.18f),
            radius = size.minDimension * 0.7f,
          ),
      )
      drawCircle(
        brush =
          Brush.radialGradient(
            colors = listOf(secondaryGlow, secondaryGlow.copy(alpha = 0f)),
            center = Offset(size.width * 0.85f, size.height * 0.85f),
            radius = size.minDimension * 0.5f,
          ),
      )
    }
    content()
  }
}

@Composable
private fun ShieldEmblemHeader(title: String, subtitle: String) {
  Column(
    horizontalAlignment = Alignment.CenterHorizontally,
    verticalArrangement = Arrangement.spacedBy(10.dp),
  ) {
    Surface(
      color = DeepSlate,
      shape = RoundedCornerShape(20.dp),
      border = BorderStroke(1.dp, HairlineSlate),
    ) {
      Canvas(
        modifier =
          Modifier
            .size(68.dp)
            .semantics { contentDescription = "VisePass Isolated Core" },
      ) {
        val scale = size.minDimension / 72f
        fun sx(x: Float) = (x - 18f) * scale
        fun sy(y: Float) = (y - 18f) * scale

        val ringPath =
          Path().apply {
            moveTo(sx(62f), sy(34.5f))
            lineTo(sx(54f), sy(30f))
            lineTo(sx(33.2f), sy(42f))
            lineTo(sx(33.2f), sy(66f))
            lineTo(sx(54f), sy(78f))
            lineTo(sx(74.8f), sy(66f))
            lineTo(sx(74.8f), sy(49f))
            lineTo(sx(68.8f), sy(52.5f))
            lineTo(sx(68.8f), sy(62.5f))
            lineTo(sx(54f), sy(71f))
            lineTo(sx(39.2f), sy(62.5f))
            lineTo(sx(39.2f), sy(45.5f))
            lineTo(sx(54f), sy(37f))
            lineTo(sx(56.8f), sy(38.6f))
            close()
          }
        val corePath =
          Path().apply {
            moveTo(sx(54f), sy(44.5f))
            lineTo(sx(62.2f), sy(49.2f))
            lineTo(sx(62.2f), sy(58.8f))
            lineTo(sx(54f), sy(63.5f))
            lineTo(sx(45.8f), sy(58.8f))
            lineTo(sx(45.8f), sy(49.2f))
            close()
          }

        drawPath(path = ringPath, color = PrecisionEmerald)
        drawPath(path = corePath, color = CrispAlabaster)
      }
    }
    Text(
      text = title,
      style = MaterialTheme.typography.headlineMedium,
      textAlign = TextAlign.Center,
    )
    Text(
      text = subtitle,
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
      textAlign = TextAlign.Center,
    )
  }
}
