package com.example.ui.screens

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.ImportExport
import androidx.compose.material.icons.filled.LockReset
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import com.example.ui.CsvExportPhase
import com.example.ui.VaultUiState
import com.example.ui.theme.NullVaultMonoTextStyle
import com.example.ui.theme.SecurityWarning
import com.keyguard.data.CsvDuplicateStrategy
import com.keyguard.data.CsvImportPreview
import com.keyguard.security.HardwareSecurityLevel
import com.keyguard.security.KdfAlgorithm

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
  uiState: VaultUiState,
  onToggleBiometrics: (Boolean) -> Unit,
  onChangeMasterPassword: (current: CharArray, next: CharArray, onDone: (Boolean, String?) -> Unit) -> Unit,
  onAutoLockTimeoutChange: (Int) -> Unit,
  onClipboardTimeoutChange: (Int) -> Unit,
  onDynamicColorChange: (Boolean) -> Unit,
  onImportCsvUri: (Context, Uri) -> Unit,
  onBeforeLaunchSafPicker: () -> Unit,
  onConfirmCsvImport: (CsvDuplicateStrategy) -> Unit,
  onDismissCsvImportPreview: () -> Unit,
  onRequestCsvExport: () -> Unit,
  onAcknowledgeCsvExportWarning: () -> Unit,
  onVerifyCsvExportPassword: (CharArray) -> Unit,
  onVerifyCsvExportBiometric: () -> Unit,
  onClearCsvExportError: () -> Unit,
  onCompleteCsvExportUri: (Context, Uri) -> Unit,
  onCancelCsvExport: () -> Unit,
) {
  val context = LocalContext.current
  var showChangePasswordDialog by remember { mutableStateOf(false) }
  var infoTopic by remember { mutableStateOf<SecurityInfoTopic?>(null) }

  val importDocumentLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
      if (uri != null) {
        onImportCsvUri(context, uri)
      }
    }

  val exportDocumentLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri ->
      if (uri != null) {
        onCompleteCsvExportUri(context, uri)
      } else {
        onCancelCsvExport()
      }
    }

  LaunchedEffect(uiState.csvExportPhase) {
    if (uiState.csvExportPhase == CsvExportPhase.READY_FOR_PICKER) {
      onBeforeLaunchSafPicker()
      exportDocumentLauncher.launch("nullvault-passwords.csv")
    }
  }

  Scaffold(
    contentWindowInsets = WindowInsets(0, 0, 0, 0),
    topBar = {
      TopAppBar(
        title = {
          Column {
            Text(
              text = "Settings",
              style = MaterialTheme.typography.titleLarge,
            )
            Text(
              text = "Security, autofill, and backups",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        },
        actions = {
          IconButton(
            onClick = { infoTopic = SecurityInfoTopic.VAULT_SECURITY },
            modifier = Modifier.testTag("settings_security_info_button"),
          ) {
            Icon(
              imageVector = Icons.Outlined.Info,
              contentDescription = "Offline security model info",
            )
          }
        },
      )
    },
  ) { innerPadding ->
    Box(
      modifier = Modifier.fillMaxSize().padding(innerPadding),
      contentAlignment = Alignment.TopCenter,
    ) {
      Column(
        modifier =
          Modifier
            .fillMaxSize()
            .widthIn(max = 640.dp)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
      ) {
        // Keystore Hardware Status Card (KeyInfo)
        val ks = uiState.keystoreStatus
        val levelLabel =
          when (ks.hardwareLevel) {
            HardwareSecurityLevel.STRONGBOX -> "StrongBox"
            HardwareSecurityLevel.TEE -> "TEE"
            HardwareSecurityLevel.SOFTWARE -> "Software"
            HardwareSecurityLevel.UNKNOWN -> if (ks.keyExists) "Unknown" else "Not Enrolled"
          }
        val levelColor =
          when (ks.hardwareLevel) {
            HardwareSecurityLevel.STRONGBOX,
            HardwareSecurityLevel.TEE -> MaterialTheme.colorScheme.primary
            HardwareSecurityLevel.SOFTWARE -> SecurityWarning
            HardwareSecurityLevel.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
          }

        Card(
          modifier = Modifier.fillMaxWidth().testTag("settings_keystore_card"),
          shape = RoundedCornerShape(20.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        ) {
          Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Icon(
                imageVector = Icons.Default.Memory,
                contentDescription = null,
                tint = levelColor,
              )
              Text(
                text = "Device Keystore",
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.weight(1f),
              )
              Surface(
                color = levelColor.copy(alpha = 0.14f),
                shape = RoundedCornerShape(50),
              ) {
                Text(
                  text = levelLabel,
                  style = MaterialTheme.typography.labelMedium.merge(NullVaultMonoTextStyle),
                  color = levelColor,
                  modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                )
              }
            }
            Text(
              text = ks.detailMessage,
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val kdfSpec = uiState.headerState.kdfSpec
            val kdfLabel =
              when (kdfSpec?.algorithm) {
                KdfAlgorithm.ARGON2ID ->
                  "Argon2id (${kdfSpec.memoryKiB / 1024} MiB, t=${kdfSpec.iterations}, p=${kdfSpec.parallelism})"
                KdfAlgorithm.PBKDF2_HMAC_SHA256 ->
                  "PBKDF2-HMAC-SHA256 (${kdfSpec.iterations} iterations)"
                null -> "Not initialized"
              }
            Text(
              text = "Key derivation: $kdfLabel",
              style = MaterialTheme.typography.labelSmall.merge(NullVaultMonoTextStyle),
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }

        // System Autofill Integration Card
        Card(
          modifier = Modifier.fillMaxWidth(),
          shape = RoundedCornerShape(20.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        ) {
          Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Icon(
                imageVector = Icons.Default.VerifiedUser,
                contentDescription = null,
                tint =
                  if (uiState.isAutofillServiceEnabled) {
                    MaterialTheme.colorScheme.primary
                  } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                  },
              )
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = "Autofill Service",
                  style = MaterialTheme.typography.titleMedium,
                )
                Text(
                  text =
                    if (uiState.isAutofillServiceEnabled) {
                      "Active as your system autofill provider."
                    } else {
                      "Enable in Android settings to fill and save logins in apps and browsers."
                    },
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }

            OutlinedButton(
              onClick = {
                val intent =
                  Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                    data = Uri.parse("package:${context.packageName}")
                  }
                runCatching { context.startActivity(intent) }.onFailure {
                  runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
                }
              },
              shape = RoundedCornerShape(12.dp),
              modifier = Modifier.fillMaxWidth().height(48.dp).testTag("settings_autofill_button"),
            ) {
              Text(
                if (uiState.isAutofillServiceEnabled) {
                  "Autofill Settings"
                } else {
                  "Enable Autofill"
                },
              )
            }
          }
        }

        // Data Portability (Chrome & Brave CSV via SAF)
        Card(
          modifier = Modifier.fillMaxWidth().testTag("settings_csv_portability_card"),
          shape = RoundedCornerShape(20.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        ) {
          Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Icon(
                imageVector = Icons.Default.ImportExport,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
              )
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = "Import & Export CSV",
                  style = MaterialTheme.typography.titleMedium,
                )
                Text(
                  text = "Compatible with Chrome and Brave password files.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              IconButton(
                onClick = { infoTopic = SecurityInfoTopic.CSV_PORTABILITY },
                modifier = Modifier.testTag("settings_csv_info_button"),
              ) {
                Icon(
                  imageVector = Icons.Outlined.Info,
                  contentDescription = "CSV format and safety info",
                  tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }

            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              OutlinedButton(
                onClick = {
                  onBeforeLaunchSafPicker()
                  importDocumentLauncher.launch(
                    arrayOf("text/csv", "text/comma-separated-values", "application/csv", "text/plain", "*/*"),
                  )
                },
                enabled = !uiState.isBusy,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f).height(48.dp).testTag("settings_import_csv_button"),
              ) {
                Icon(
                  imageVector = Icons.Default.UploadFile,
                  contentDescription = null,
                  modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Import")
              }

              OutlinedButton(
                onClick = onRequestCsvExport,
                enabled = !uiState.isBusy && uiState.entries.isNotEmpty(),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f).height(48.dp).testTag("settings_export_csv_button"),
              ) {
                Icon(
                  imageVector = Icons.Default.Download,
                  contentDescription = null,
                  modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Export")
              }
            }
          }
        }

        // Authentication & Keys
        Card(
          modifier = Modifier.fillMaxWidth(),
          shape = RoundedCornerShape(20.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        ) {
          Column(modifier = Modifier.padding(18.dp)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
              Icon(
                imageVector = Icons.Default.Fingerprint,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
              )
              Column(modifier = Modifier.weight(1f)) {
                Text("Biometric Unlock", style = MaterialTheme.typography.titleMedium)
                Text(
                  text =
                    if (ks.biometricAvailable) {
                      "Use your fingerprint to unlock NullVault."
                    } else {
                      "No biometrics enrolled on this device."
                    },
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              Switch(
                checked = uiState.headerState.biometricEnabled,
                enabled = ks.biometricAvailable || uiState.headerState.biometricEnabled,
                onCheckedChange = onToggleBiometrics,
                modifier = Modifier.testTag("settings_biometric_switch"),
              )
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 14.dp))

            Row(
              modifier =
                Modifier
                  .fillMaxWidth()
                  .clickable { showChangePasswordDialog = true }
                  .padding(vertical = 6.dp)
                  .testTag("settings_change_password_row"),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
              Icon(
                imageVector = Icons.Default.Password,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
              )
              Column(modifier = Modifier.weight(1f)) {
                Text("Change Master Password", style = MaterialTheme.typography.titleMedium)
                Text(
                  text = "Update the password used to unlock your vault.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }
          }
        }

        // Session & Clipboard Hygiene
        Card(
          modifier = Modifier.fillMaxWidth(),
          shape = RoundedCornerShape(20.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        ) {
          Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Icon(
                imageVector = Icons.Default.LockReset,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
              )
              Text("Auto-Lock", style = MaterialTheme.typography.titleMedium)
            }
            FlowRow(
              horizontalArrangement = Arrangement.spacedBy(8.dp),
              verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
              listOf(0 to "Immediate", 30 to "30s", 60 to "1m", 300 to "5m").forEach {
                (seconds, label) ->
                FilterChip(
                  selected = uiState.headerState.autoLockTimeoutSeconds == seconds,
                  onClick = { onAutoLockTimeoutChange(seconds) },
                  label = { Text(label) },
                )
              }
            }

            HorizontalDivider()

            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Icon(
                imageVector = Icons.Default.Timer,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
              )
              Text("Clear Clipboard", style = MaterialTheme.typography.titleMedium)
            }
            FlowRow(
              horizontalArrangement = Arrangement.spacedBy(8.dp),
              verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
              listOf(15 to "15s", 30 to "30s", 60 to "60s").forEach { (seconds, label) ->
                FilterChip(
                  selected = uiState.headerState.clipboardTimeoutSeconds == seconds,
                  onClick = { onClipboardTimeoutChange(seconds) },
                  label = { Text(label) },
                )
              }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
              HorizontalDivider()
              Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
              ) {
                Icon(
                  imageVector = Icons.Default.AutoFixHigh,
                  contentDescription = null,
                  tint = MaterialTheme.colorScheme.primary,
                )
                Column(modifier = Modifier.weight(1f)) {
                  Text("Dynamic Color", style = MaterialTheme.typography.titleMedium)
                  Text(
                    text = "Match your device wallpaper colors (Material You).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
                Switch(
                  checked = uiState.headerState.dynamicColorEnabled,
                  onCheckedChange = onDynamicColorChange,
                  modifier = Modifier.testTag("settings_dynamic_color_switch"),
                )
              }
            }
          }
        }
      }
    }
  }

  uiState.csvImportPreview?.let { preview ->
    CsvImportPreviewDialog(
      preview = preview,
      isBusy = uiState.isBusy,
      onDismiss = onDismissCsvImportPreview,
      onConfirm = onConfirmCsvImport,
    )
  }

  when (uiState.csvExportPhase) {
    CsvExportPhase.WARNING -> {
      CsvExportWarningDialog(
        entryCount = uiState.entries.size,
        onDismiss = onCancelCsvExport,
        onContinue = onAcknowledgeCsvExportWarning,
      )
    }
    CsvExportPhase.REAUTH -> {
      CsvExportReauthDialog(
        uiState = uiState,
        onDismiss = onCancelCsvExport,
        onVerifyPassword = onVerifyCsvExportPassword,
        onVerifyBiometric = onVerifyCsvExportBiometric,
        onClearError = onClearCsvExportError,
      )
    }
    CsvExportPhase.IDLE,
    CsvExportPhase.READY_FOR_PICKER -> Unit
  }

  if (showChangePasswordDialog) {
    ChangeMasterPasswordDialog(
      isBusy = uiState.isBusy,
      cooldownRemainingSeconds = uiState.cooldownRemainingSeconds,
      onDismiss = { if (!uiState.isBusy) showChangePasswordDialog = false },
      onSubmit = { current, next, setError ->
        onChangeMasterPassword(current, next) { success, err ->
          if (success) {
            showChangePasswordDialog = false
          } else {
            setError(err ?: "Unable to change password.")
          }
        }
      },
    )
  }
  infoTopic?.let { topic ->
    SecurityInfoDialog(
      topic = topic,
      onDismiss = { infoTopic = null },
    )
  }
}

@Composable
private fun CsvImportPreviewDialog(
  preview: CsvImportPreview,
  isBusy: Boolean,
  onDismiss: () -> Unit,
  onConfirm: (CsvDuplicateStrategy) -> Unit,
) {
  var selectedStrategy by remember { mutableStateOf(CsvDuplicateStrategy.SKIP) }
  val canImport =
    preview.newCount > 0 || (preview.duplicateCount > 0 && selectedStrategy == CsvDuplicateStrategy.OVERWRITE)

  AlertDialog(
    onDismissRequest = { if (!isBusy) onDismiss() },
    properties =
      DialogProperties(
        securePolicy = SecureFlagPolicy.SecureOn,
        dismissOnBackPress = !isBusy,
        dismissOnClickOutside = !isBusy,
      ),
    title = {
      SecureDialogWindowEffect()
      Text("Import Passwords")
    },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Surface(
          color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
          shape = RoundedCornerShape(14.dp),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Text(
              text = "${preview.newCount} new credential(s)",
              style = MaterialTheme.typography.bodyMedium,
              fontWeight = FontWeight.Medium,
            )
            if (preview.vaultDuplicateCount > 0) {
              Text(
                text = "${preview.vaultDuplicateCount} already in vault",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
            if (preview.intraCsvDuplicateCount > 0) {
              Text(
                text = "${preview.intraCsvDuplicateCount} duplicate row(s) in file",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
            if (preview.duplicateCount == 0) {
              Text(
                text = "No duplicates found",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
            if (preview.skippedInvalidCount > 0) {
              Text(
                text = "${preview.skippedInvalidCount} incomplete row(s) skipped",
                style = MaterialTheme.typography.bodySmall,
                color = SecurityWarning,
              )
            }
          }
        }

        if (preview.duplicateCount > 0) {
          Text(
            text = "Duplicate entries",
            style = MaterialTheme.typography.titleSmall,
          )

          Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(
              modifier =
                Modifier
                  .fillMaxWidth()
                  .clickable { selectedStrategy = CsvDuplicateStrategy.SKIP }
                  .padding(vertical = 4.dp)
                  .testTag("csv_dup_skip"),
              verticalAlignment = Alignment.CenterVertically,
            ) {
              RadioButton(
                selected = selectedStrategy == CsvDuplicateStrategy.SKIP,
                onClick = { selectedStrategy = CsvDuplicateStrategy.SKIP },
              )
              Spacer(modifier = Modifier.width(6.dp))
              Column {
                Text("Skip duplicates", style = MaterialTheme.typography.bodyMedium)
                Text(
                  text = "Keep existing entries unchanged.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }

            Row(
              modifier =
                Modifier
                  .fillMaxWidth()
                  .clickable { selectedStrategy = CsvDuplicateStrategy.OVERWRITE }
                  .padding(vertical = 4.dp)
                  .testTag("csv_dup_overwrite"),
              verticalAlignment = Alignment.CenterVertically,
            ) {
              RadioButton(
                selected = selectedStrategy == CsvDuplicateStrategy.OVERWRITE,
                onClick = { selectedStrategy = CsvDuplicateStrategy.OVERWRITE },
              )
              Spacer(modifier = Modifier.width(6.dp))
              Column {
                Text("Overwrite duplicates", style = MaterialTheme.typography.bodyMedium)
                Text(
                  text = "Replace matches with the latest row in the file.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }
          }
        }
      }
    },
    confirmButton = {
      Button(
        onClick = { onConfirm(selectedStrategy) },
        enabled = !isBusy && canImport,
        modifier = Modifier.testTag("csv_import_confirm_button"),
      ) {
        if (isBusy) {
          CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
          Spacer(modifier = Modifier.width(8.dp))
          Text("Importing…")
        } else {
          Text("Import")
        }
      }
    },
    dismissButton = {
      OutlinedButton(onClick = onDismiss, enabled = !isBusy) {
        Text("Cancel")
      }
    },
  )
}

@Composable
private fun CsvExportWarningDialog(
  entryCount: Int,
  onDismiss: () -> Unit,
  onContinue: () -> Unit,
) {
  AlertDialog(
    onDismissRequest = onDismiss,
    properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    icon = {
      SecureDialogWindowEffect()
      Icon(
        imageVector = Icons.Default.Warning,
        contentDescription = null,
        tint = SecurityWarning,
      )
    },
    title = { Text("Unencrypted CSV Export") },
    text = {
      Text(
        text =
          "Exporting $entryCount password(s) creates an unencrypted CSV file.\n\n" +
            "Anyone with access to this file can read your passwords. " +
            "Import it directly into your browser, avoid opening it in spreadsheet apps, and delete it immediately afterward.",
        style = MaterialTheme.typography.bodyMedium,
      )
    },
    confirmButton = {
      Button(
        onClick = onContinue,
        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
        modifier = Modifier.testTag("csv_export_warning_continue_button"),
      ) {
        Text("Continue")
      }
    },
    dismissButton = {
      OutlinedButton(onClick = onDismiss) { Text("Cancel") }
    },
  )
}

@Composable
private fun CsvExportReauthDialog(
  uiState: VaultUiState,
  onDismiss: () -> Unit,
  onVerifyPassword: (CharArray) -> Unit,
  onVerifyBiometric: () -> Unit,
  onClearError: () -> Unit,
) {
  var password by remember { mutableStateOf("") }
  val isLockedOut = uiState.cooldownRemainingSeconds > 0
  val canUseBiometric =
    !uiState.headerState.isIntegrityTampered &&
      uiState.headerState.biometricEnabled &&
      uiState.keystoreStatus.biometricAvailable &&
      !uiState.keystoreStatus.keyInvalidated

  AlertDialog(
    onDismissRequest = { if (!uiState.isBusy) onDismiss() },
    properties =
      DialogProperties(
        securePolicy = SecureFlagPolicy.SecureOn,
        dismissOnBackPress = !uiState.isBusy,
        dismissOnClickOutside = !uiState.isBusy,
      ),
    title = {
      SecureDialogWindowEffect()
      Text("Confirm Identity")
    },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
          text = "Verify your Master Password or fingerprint before saving the CSV file.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        OutlinedTextField(
          value = password,
          onValueChange = {
            password = it
            onClearError()
          },
          label = { Text("Master Password") },
          singleLine = true,
          enabled = !uiState.isBusy && !isLockedOut,
          visualTransformation = PasswordVisualTransformation(),
          modifier = Modifier.fillMaxWidth().testTag("csv_export_reauth_password_input"),
        )

        val errMsg =
          if (isLockedOut) {
            "Too many failed attempts. Wait ${uiState.cooldownRemainingSeconds}s."
          } else {
            uiState.csvExportError
          }
        if (errMsg != null) {
          Text(
            text = errMsg,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
          )
        }

        if (canUseBiometric) {
          OutlinedButton(
            onClick = onVerifyBiometric,
            enabled = !uiState.isBusy,
            modifier =
              Modifier.fillMaxWidth().height(48.dp).testTag("csv_export_reauth_biometric_button"),
          ) {
            Icon(
              imageVector = Icons.Default.Fingerprint,
              contentDescription = null,
              modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text("Verify with Fingerprint")
          }
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          val chars = password.toCharArray()
          password = ""
          onVerifyPassword(chars)
        },
        enabled = !uiState.isBusy && !isLockedOut && password.isNotEmpty(),
        modifier = Modifier.testTag("csv_export_reauth_confirm_button"),
      ) {
        if (uiState.isBusy) {
          CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
          Spacer(modifier = Modifier.width(8.dp))
          Text("Verifying…")
        } else if (isLockedOut) {
          Text("Wait ${uiState.cooldownRemainingSeconds}s")
        } else {
          Text("Continue")
        }
      }
    },
    dismissButton = {
      OutlinedButton(
        onClick = {
          password = ""
          onDismiss()
        },
        enabled = !uiState.isBusy,
      ) {
        Text("Cancel")
      }
    },
  )
}

@Composable
private fun ChangeMasterPasswordDialog(
  isBusy: Boolean,
  cooldownRemainingSeconds: Int,
  onDismiss: () -> Unit,
  onSubmit: (current: CharArray, next: CharArray, setError: (String) -> Unit) -> Unit,
) {
  var currentPassword by remember { mutableStateOf("") }
  var newPassword by remember { mutableStateOf("") }
  var confirmPassword by remember { mutableStateOf("") }
  var error by remember { mutableStateOf<String?>(null) }
  val isLockedOut = cooldownRemainingSeconds > 0

  AlertDialog(
    onDismissRequest = onDismiss,
    properties =
      DialogProperties(
        securePolicy = SecureFlagPolicy.SecureOn,
        dismissOnBackPress = !isBusy,
        dismissOnClickOutside = !isBusy,
      ),
    title = {
      SecureDialogWindowEffect()
      Text("Change Master Password")
    },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        OutlinedTextField(
          value = currentPassword,
          onValueChange = {
            currentPassword = it
            error = null
          },
          label = { Text("Current Master Password") },
          singleLine = true,
          enabled = !isBusy && !isLockedOut,
          visualTransformation = PasswordVisualTransformation(),
          modifier = Modifier.fillMaxWidth().testTag("change_pw_current_input"),
        )
        OutlinedTextField(
          value = newPassword,
          onValueChange = {
            newPassword = it
            error = null
          },
          label = { Text("New Master Password") },
          singleLine = true,
          enabled = !isBusy && !isLockedOut,
          visualTransformation = PasswordVisualTransformation(),
          modifier = Modifier.fillMaxWidth().testTag("change_pw_new_input"),
        )
        OutlinedTextField(
          value = confirmPassword,
          onValueChange = {
            confirmPassword = it
            error = null
          },
          label = { Text("Confirm New Password") },
          singleLine = true,
          enabled = !isBusy && !isLockedOut,
          visualTransformation = PasswordVisualTransformation(),
          modifier = Modifier.fillMaxWidth().testTag("change_pw_confirm_input"),
        )
        val displayError =
          if (isLockedOut) {
            "Too many failed attempts. Wait ${cooldownRemainingSeconds}s."
          } else {
            error
          }
        if (displayError != null) {
          Text(
            text = displayError,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
          )
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          when {
            currentPassword.isEmpty() -> error = "Enter your current Master Password."
            newPassword.length < 8 -> error = "New Master Password must be at least 8 characters."
            newPassword != confirmPassword -> error = "New passwords do not match."
            else -> {
              val curChars = currentPassword.toCharArray()
              val newChars = newPassword.toCharArray()
              currentPassword = ""
              newPassword = ""
              confirmPassword = ""
              onSubmit(curChars, newChars) { msg -> error = msg }
            }
          }
        },
        enabled = !isBusy && !isLockedOut,
        modifier = Modifier.testTag("change_pw_submit_button"),
      ) {
        if (isBusy) {
          CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
          Spacer(modifier = Modifier.width(8.dp))
          Text("Updating…")
        } else if (isLockedOut) {
          Text("Wait ${cooldownRemainingSeconds}s")
        } else {
          Text("Update")
        }
      }
    },
    dismissButton = {
      OutlinedButton(onClick = onDismiss, enabled = !isBusy) { Text("Cancel") }
    },
  )
}
