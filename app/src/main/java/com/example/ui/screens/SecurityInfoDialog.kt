package com.example.ui.screens

import android.view.WindowManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy

internal enum class SecurityInfoTopic {
  VAULT_SECURITY,
  CSV_PORTABILITY,
}

@Composable
internal fun SecurityInfoDialog(
  topic: SecurityInfoTopic,
  onDismiss: () -> Unit,
) {
  AlertDialog(
    onDismissRequest = onDismiss,
    properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    icon = {
      SecureDialogWindowEffect()
      Icon(
        imageVector = Icons.Outlined.Info,
        contentDescription = null,
        tint = MaterialTheme.colorScheme.primary,
      )
    },
    title = {
      Text(
        when (topic) {
          SecurityInfoTopic.VAULT_SECURITY -> "Offline Security Model"
          SecurityInfoTopic.CSV_PORTABILITY -> "CSV Format & Safety"
        },
      )
    },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        when (topic) {
          SecurityInfoTopic.VAULT_SECURITY -> {
            Text(
              text =
                "NullVault declares no network or storage permissions and disables cloud/ADB backups. Credentials are encrypted locally with AES-256-GCM and unlocked with Argon2id or device biometrics.",
              style = MaterialTheme.typography.bodySmall,
            )
            Text(
              text =
                "For full cryptographic details, threat model, and limitations, see README.md and SECURITY.md in the NullVault GitHub repository.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
          SecurityInfoTopic.CSV_PORTABILITY -> {
            Text(
              text =
                "Imports and exports standard Chrome/Brave CSV files (name, url, username, password, note) using Android's system document picker.",
              style = MaterialTheme.typography.bodySmall,
            )
            Text(
              text =
                "Exported CSV files are unencrypted. Import directly into your browser, avoid spreadsheet apps, and delete the file immediately afterward. See README.md and SECURITY.md in the NullVault GitHub repository for details.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }
      }
    },
    confirmButton = {
      TextButton(onClick = onDismiss) {
        Text("Close")
      }
    },
  )
}

@Composable
internal fun SecureDialogWindowEffect() {
  val view = LocalView.current
  DisposableEffect(view) {
    view.rootView.filterTouchesWhenObscured = true
    val window = (view.parent as? DialogWindowProvider)?.window
    window?.setFlags(
      WindowManager.LayoutParams.FLAG_SECURE,
      WindowManager.LayoutParams.FLAG_SECURE,
    )
    window?.decorView?.filterTouchesWhenObscured = true
    onDispose {}
  }
}
