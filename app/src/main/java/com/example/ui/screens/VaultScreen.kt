package com.example.ui.screens

import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.ui.VaultUiState
import com.example.ui.theme.NullVaultMonoTextStyle
import com.keyguard.data.VaultEntry
import com.keyguard.security.AesGcmCipher
import com.keyguard.security.PasswordGenerator
import com.keyguard.security.PasswordOptions

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(
  uiState: VaultUiState,
  onSearchQueryChange: (String) -> Unit,
  onSaveEntry: (existingId: String?, title: String, packageOrDomain: String, username: String, passwordChars: CharArray, notes: String) -> Unit,
  onDeleteEntry: (String) -> Unit,
  onCopyUsername: (String) -> Unit,
  onCopyPassword: (VaultEntry) -> Unit,
  onClearClipboard: () -> Unit,
  onLockVault: () -> Unit,
) {
  var selectedEntry by remember { mutableStateOf<VaultEntry?>(null) }
  var editingEntry by remember { mutableStateOf<VaultEntry?>(null) }
  var showCreateDialog by remember { mutableStateOf(false) }

  BackHandler(enabled = selectedEntry != null || editingEntry != null || showCreateDialog) {
    selectedEntry = null
    editingEntry = null
    showCreateDialog = false
  }

  Scaffold(
    contentWindowInsets = WindowInsets(0, 0, 0, 0),
    topBar = {
      TopAppBar(
        title = {
          Column {
            Text(
              text = "NullVault",
              style = MaterialTheme.typography.titleLarge,
            )
            Text(
              text = "${uiState.entries.size} encrypted credentials",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        },
        actions = {
          IconButton(
            onClick = onLockVault,
            modifier = Modifier.testTag("vault_lock_now_button"),
          ) {
            Icon(
              imageVector = Icons.Default.Lock,
              contentDescription = "Lock Vault",
            )
          }
        },
      )
    },
    floatingActionButton = {
      FloatingActionButton(
        onClick = { showCreateDialog = true },
        containerColor = MaterialTheme.colorScheme.primary,
        contentColor = MaterialTheme.colorScheme.onPrimary,
        modifier = Modifier.testTag("vault_add_entry_fab"),
      ) {
        Icon(imageVector = Icons.Default.Add, contentDescription = "Add credential")
      }
    },
  ) { innerPadding ->
    Box(
      modifier = Modifier.fillMaxSize().padding(innerPadding),
      contentAlignment = Alignment.TopCenter,
    ) {
      Column(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp).padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        OutlinedTextField(
          value = uiState.searchQuery,
          onValueChange = onSearchQueryChange,
          placeholder = { Text("Search title, domain, package, or username…") },
          leadingIcon = { Icon(imageVector = Icons.Default.Search, contentDescription = null) },
          trailingIcon = {
            if (uiState.searchQuery.isNotEmpty()) {
              IconButton(onClick = { onSearchQueryChange("") }) {
                Icon(imageVector = Icons.Default.Close, contentDescription = "Clear search")
              }
            }
          },
          singleLine = true,
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier.fillMaxWidth().testTag("vault_search_input"),
        )

        AnimatedVisibility(visible = uiState.clipboardStatus != null) {
          uiState.clipboardStatus?.let { clip ->
            Surface(
              color = MaterialTheme.colorScheme.primaryContainer,
              shape = RoundedCornerShape(14.dp),
              modifier = Modifier.fillMaxWidth().testTag("clipboard_countdown_banner"),
            ) {
              Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
              ) {
                Icon(
                  imageVector = Icons.Default.Timer,
                  contentDescription = null,
                  tint = MaterialTheme.colorScheme.onPrimaryContainer,
                  modifier = Modifier.size(18.dp),
                )
                Text(
                  text = "${clip.label} copied • clearing in ${clip.remainingSeconds}s",
                  style = MaterialTheme.typography.labelMedium.merge(NullVaultMonoTextStyle),
                  color = MaterialTheme.colorScheme.onPrimaryContainer,
                  modifier = Modifier.weight(1f),
                )
                TextButton(onClick = onClearClipboard) {
                  Text("Clear Now")
                }
              }
            }
          }
        }

        val itemsList = uiState.filteredEntries
        if (itemsList.isEmpty()) {
          EmptyVaultState(
            isSearching = uiState.searchQuery.isNotBlank(),
            onAddClick = { showCreateDialog = true },
          )
        } else {
          LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(bottom = 96.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            items(itemsList, key = { it.id }) { entry ->
              VaultEntryCard(
                entry = entry,
                onClick = { selectedEntry = entry },
                onCopyUsername = {
                  if (entry.username.isNotBlank()) {
                    onCopyUsername(entry.username)
                  }
                },
                onCopyPassword = { onCopyPassword(entry) },
              )
            }
          }
        }
      }
    }
  }

  selectedEntry?.let { entry ->
    val current = uiState.entries.find { it.id == entry.id } ?: entry
    EntryDetailSheet(
      entry = current,
      onDismiss = { selectedEntry = null },
      onCopyUsername = { onCopyUsername(current.username) },
      onCopyPassword = { onCopyPassword(current) },
      onEdit = {
        selectedEntry = null
        editingEntry = current
      },
      onDelete = {
        selectedEntry = null
        onDeleteEntry(current.id)
      },
    )
  }

  if (showCreateDialog || editingEntry != null) {
    EntryEditorDialog(
      initialEntry = editingEntry,
      generatorOptions = uiState.generatorOptions,
      onDismiss = {
        showCreateDialog = false
        editingEntry = null
      },
      onSave = { title, pkgOrDomain, username, passwordChars, notes ->
        onSaveEntry(editingEntry?.id, title, pkgOrDomain, username, passwordChars, notes)
        showCreateDialog = false
        editingEntry = null
      },
    )
  }
}

@Composable
private fun VaultEntryCard(
  entry: VaultEntry,
  onClick: () -> Unit,
  onCopyUsername: () -> Unit,
  onCopyPassword: () -> Unit,
) {
  Card(
    modifier =
      Modifier
        .fillMaxWidth()
        .clickable(onClick = onClick)
        .testTag("vault_entry_card_${entry.id}"),
    shape = RoundedCornerShape(18.dp),
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
  ) {
    Row(
      modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
      Surface(
        color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.size(44.dp),
      ) {
        Box(contentAlignment = Alignment.Center) {
          Text(
            text = entry.title.firstOrNull()?.uppercase() ?: "N",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary,
          )
        }
      }

      Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
          text = entry.title.ifBlank { entry.packageOrDomain },
          style = MaterialTheme.typography.titleMedium,
          maxLines = 1,
          overflow = TextOverflow.Ellipsis,
        )
        if (entry.username.isNotBlank()) {
          Text(
            text = entry.username,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
        if (entry.packageOrDomain.isNotBlank()) {
            Text(
              text = entry.packageOrDomain,
              style = MaterialTheme.typography.labelSmall.merge(NullVaultMonoTextStyle),
              color = MaterialTheme.colorScheme.primary,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
        }
      }

      if (entry.username.isNotBlank()) {
        IconButton(onClick = onCopyUsername) {
          Icon(
            imageVector = Icons.Default.Person,
            contentDescription = "Copy username",
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      }
      IconButton(
        onClick = onCopyPassword,
        modifier = Modifier.testTag("copy_password_${entry.id}"),
      ) {
        Icon(
          imageVector = Icons.Default.Key,
          contentDescription = "Copy password",
          tint = MaterialTheme.colorScheme.primary,
        )
      }
    }
  }
}

@Composable
private fun EmptyVaultState(isSearching: Boolean, onAddClick: () -> Unit) {
  Column(
    modifier = Modifier.fillMaxSize().padding(32.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
    verticalArrangement = Arrangement.Center,
  ) {
    Surface(
      color = MaterialTheme.colorScheme.surfaceVariant,
      shape = RoundedCornerShape(24.dp),
    ) {
      Icon(
        imageVector = Icons.Default.Key,
        contentDescription = null,
        tint = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(20.dp).size(40.dp),
      )
    }
    Spacer(modifier = Modifier.height(16.dp))
    Text(
      text = if (isSearching) "No matching credentials" else "Your Vault is Empty",
      style = MaterialTheme.typography.titleLarge,
      fontWeight = FontWeight.SemiBold,
    )
    Spacer(modifier = Modifier.height(6.dp))
    Text(
      text =
        if (isSearching) {
          "Try searching another service title, domain, package name, or username."
        } else {
          "Add your first login credential to encrypt it offline with AES-256-GCM."
        },
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    if (!isSearching) {
      Spacer(modifier = Modifier.height(18.dp))
      Button(
        onClick = onAddClick,
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.testTag("empty_add_entry_button"),
      ) {
        Icon(imageVector = Icons.Default.Add, contentDescription = null)
        Spacer(modifier = Modifier.width(8.dp))
        Text("Add Credential")
      }
    }
  }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EntryDetailSheet(
  entry: VaultEntry,
  onDismiss: () -> Unit,
  onCopyUsername: () -> Unit,
  onCopyPassword: () -> Unit,
  onEdit: () -> Unit,
  onDelete: () -> Unit,
) {
  var passwordVisible by remember { mutableStateOf(false) }
  var confirmDelete by remember { mutableStateOf(false) }
  val lifecycleOwner = LocalLifecycleOwner.current

  DisposableEffect(lifecycleOwner) {
    val observer =
      LifecycleEventObserver { _, event ->
        if (event == Lifecycle.Event.ON_STOP) {
          passwordVisible = false
        }
      }
    lifecycleOwner.lifecycle.addObserver(observer)
    onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
  }

  val revealedChars =
    remember(entry.id, passwordVisible) {
      if (passwordVisible) entry.copyPasswordChars() else null
    }
  DisposableEffect(revealedChars) {
    onDispose {
      AesGcmCipher.wipe(revealedChars)
    }
  }

  ModalBottomSheet(
    onDismissRequest = onDismiss,
    properties = ModalBottomSheetProperties(securePolicy = SecureFlagPolicy.SecureOn),
  ) {
    SecureDialogWindowEffect()
    Column(
      modifier =
        Modifier
          .fillMaxWidth()
          .verticalScroll(rememberScrollState())
          .padding(horizontal = 24.dp, vertical = 8.dp),
      verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Column(modifier = Modifier.weight(1f)) {
          Text(
            text = entry.title.ifBlank { "Credential" },
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
          )
          if (entry.packageOrDomain.isNotBlank()) {
            Text(
              text = entry.packageOrDomain,
              style = MaterialTheme.typography.labelMedium.merge(NullVaultMonoTextStyle),
              color = MaterialTheme.colorScheme.primary,
            )
          }
        }
        IconButton(onClick = onEdit, modifier = Modifier.testTag("detail_edit_button")) {
          Icon(imageVector = Icons.Default.Edit, contentDescription = "Edit entry")
        }
        IconButton(
          onClick = { confirmDelete = true },
          modifier = Modifier.testTag("detail_delete_button"),
        ) {
          Icon(
            imageVector = Icons.Default.DeleteOutline,
            contentDescription = "Delete entry",
            tint = MaterialTheme.colorScheme.error,
          )
        }
      }

      HorizontalDivider()

      if (entry.username.isNotBlank()) {
        DetailFieldRow(
          label = "Username / Email",
          value = entry.username,
          mono = false,
          onCopy = onCopyUsername,
        )
      }

      Surface(
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Row(
          modifier = Modifier.padding(14.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Column(modifier = Modifier.weight(1f)) {
            Text(
              text = "Password",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
              text =
                if (passwordVisible && revealedChars != null) {
                  String(revealedChars)
                } else {
                  "•".repeat(entry.passwordLength().coerceIn(8, 24))
                },
              style = MaterialTheme.typography.bodyLarge.merge(NullVaultMonoTextStyle),
            )
          }
          IconButton(
            onClick = { passwordVisible = !passwordVisible },
            modifier = Modifier.testTag("detail_toggle_password_visibility"),
          ) {
            Icon(
              imageVector =
                if (passwordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
              contentDescription = if (passwordVisible) "Hide password" else "Reveal password",
            )
          }
          IconButton(
            onClick = onCopyPassword,
            modifier = Modifier.testTag("detail_copy_password_button"),
          ) {
            Icon(
              imageVector = Icons.Default.ContentCopy,
              contentDescription = "Copy password",
              tint = MaterialTheme.colorScheme.primary,
            )
          }
        }
      }

      if (entry.notes.isNotBlank()) {
        Surface(
          color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
          shape = RoundedCornerShape(14.dp),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(modifier = Modifier.padding(14.dp)) {
            Text(
              text = "Notes",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(text = entry.notes, style = MaterialTheme.typography.bodyMedium)
          }
        }
      }

      Spacer(modifier = Modifier.height(16.dp))
    }
  }

  if (confirmDelete) {
    AlertDialog(
      onDismissRequest = { confirmDelete = false },
      properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
      title = {
        SecureDialogWindowEffect()
        Text("Delete Credential?")
      },
      text = { Text("This encrypted entry will be permanently removed from your local vault.") },
      confirmButton = {
        Button(
          onClick = {
            confirmDelete = false
            onDelete()
          },
          colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
        ) {
          Text("Delete")
        }
      },
      dismissButton = {
        TextButton(onClick = { confirmDelete = false }) { Text("Cancel") }
      },
    )
  }
}

@Composable
private fun DetailFieldRow(
  label: String,
  value: String,
  mono: Boolean,
  onCopy: () -> Unit,
) {
  Surface(
    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
    shape = RoundedCornerShape(14.dp),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Row(
      modifier = Modifier.padding(14.dp),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      Column(modifier = Modifier.weight(1f)) {
        Text(
          text = label,
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
          text = value,
          style =
            if (mono) {
              MaterialTheme.typography.bodyLarge.merge(NullVaultMonoTextStyle)
            } else {
              MaterialTheme.typography.bodyLarge
            },
        )
      }
      IconButton(onClick = onCopy) {
        Icon(
          imageVector = Icons.Default.ContentCopy,
          contentDescription = "Copy $label",
          tint = MaterialTheme.colorScheme.primary,
        )
      }
    }
  }
}

@Composable
private fun EntryEditorDialog(
  initialEntry: VaultEntry?,
  generatorOptions: PasswordOptions,
  onDismiss: () -> Unit,
  onSave: (title: String, packageOrDomain: String, username: String, passwordChars: CharArray, notes: String) -> Unit,
) {
  var title by remember { mutableStateOf(initialEntry?.title.orEmpty()) }
  var packageOrDomain by remember { mutableStateOf(initialEntry?.packageOrDomain.orEmpty()) }
  var username by remember { mutableStateOf(initialEntry?.username.orEmpty()) }
  var password by remember(initialEntry?.id) {
    val chars = initialEntry?.copyPasswordChars()
    val initial =
      if (chars != null) {
        try {
          String(chars)
        } finally {
          AesGcmCipher.wipe(chars)
        }
      } else {
        ""
      }
    mutableStateOf(initial)
  }
  var notes by remember { mutableStateOf(initialEntry?.notes.orEmpty()) }
  var showPassword by remember { mutableStateOf(initialEntry == null) }
  var error by remember { mutableStateOf<String?>(null) }

  AlertDialog(
    onDismissRequest = {
      password = ""
      onDismiss()
    },
    properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    title = {
      SecureDialogWindowEffect()
      Text(if (initialEntry == null) "New Credential" else "Edit Credential")
    },
    text = {
      Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        OutlinedTextField(
          value = title,
          onValueChange = {
            title = it
            error = null
          },
          label = { Text("Title / Service") },
          placeholder = { Text("e.g. GitHub") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("editor_title_input"),
        )
        OutlinedTextField(
          value = packageOrDomain,
          onValueChange = { packageOrDomain = it },
          label = { Text("App Package or Web Domain") },
          placeholder = { Text("github.com or com.github.android") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("editor_domain_input"),
        )
        OutlinedTextField(
          value = username,
          onValueChange = { username = it },
          label = { Text("Username / Email") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("editor_username_input"),
        )
        OutlinedTextField(
          value = password,
          onValueChange = {
            password = it
            error = null
          },
          label = { Text("Password") },
          singleLine = true,
          visualTransformation =
            if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
          trailingIcon = {
            Row {
              IconButton(
                onClick = {
                  val chars = PasswordGenerator.generateChars(generatorOptions)
                  try {
                    password = String(chars)
                  } finally {
                    AesGcmCipher.wipe(chars)
                  }
                  showPassword = true
                  error = null
                },
                modifier = Modifier.testTag("editor_generate_password_button"),
              ) {
                Icon(
                  imageVector = Icons.Default.AutoAwesome,
                  contentDescription = "Generate password",
                  tint = MaterialTheme.colorScheme.primary,
                )
              }
              IconButton(onClick = { showPassword = !showPassword }) {
                Icon(
                  imageVector =
                    if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                  contentDescription = if (showPassword) "Hide password" else "Show password",
                )
              }
            }
          },
          modifier = Modifier.fillMaxWidth().testTag("editor_password_input"),
        )
        OutlinedTextField(
          value = notes,
          onValueChange = { notes = it },
          label = { Text("Short Notes (optional)") },
          maxLines = 3,
          modifier = Modifier.fillMaxWidth().testTag("editor_notes_input"),
        )
        if (error != null) {
          Text(
            text = error.orEmpty(),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
          )
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          if (title.isBlank() && packageOrDomain.isBlank()) {
            error = "Enter a service title or package/domain."
          } else if (password.isEmpty()) {
            error = "Password cannot be empty."
          } else {
            val chars = password.toCharArray()
            password = ""
            onSave(
              title.ifBlank { packageOrDomain.trim() },
              packageOrDomain,
              username,
              chars,
              notes,
            )
          }
        },
        modifier = Modifier.testTag("editor_save_button"),
      ) {
        Text("Save")
      }
    },
    dismissButton = {
      OutlinedButton(
        onClick = {
          password = ""
          onDismiss()
        },
      ) {
        Text("Cancel")
      }
    },
  )
}

@Composable
private fun SecureDialogWindowEffect() {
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
