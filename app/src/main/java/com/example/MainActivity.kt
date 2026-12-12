package com.example

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.ui.VaultUiState
import com.example.ui.VaultViewModel
import com.example.ui.VaultViewModelFactory
import com.example.ui.screens.GeneratorScreen
import com.example.ui.screens.LockVaultScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SetupVaultScreen
import com.example.ui.screens.VaultScreen
import com.example.ui.theme.NullVaultTheme
import com.keyguard.security.BiometricKeyInvalidatedException
import kotlinx.serialization.Serializable

@Serializable data object VaultRoute

@Serializable data object GeneratorRoute

@Serializable data object SettingsRoute

class MainActivity : FragmentActivity() {

  private val viewModel: VaultViewModel by viewModels {
    VaultViewModelFactory((application as KeyGuardApplication).container)
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    // Prevent screenshots, screen recording, and recent-apps preview leaks.
    window.setFlags(
      WindowManager.LayoutParams.FLAG_SECURE,
      WindowManager.LayoutParams.FLAG_SECURE,
    )
    window.decorView.filterTouchesWhenObscured = true
    enableEdgeToEdge()

    setContent {
      val uiState by viewModel.uiState.collectAsStateWithLifecycle()
      val lifecycleOwner = LocalLifecycleOwner.current

      DisposableEffect(lifecycleOwner) {
        val observer =
          LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
              viewModel.refreshSystemStatus(this@MainActivity)
            }
          }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
      }

      NullVaultTheme(dynamicColor = uiState.headerState.dynamicColorEnabled) {
        when {
          uiState.isLoadingHeader -> {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
              CircularProgressIndicator()
            }
          }
          !uiState.headerState.isInitialized -> {
            SetupVaultScreen(
              uiState = uiState,
              onCreateVault = { passwordChars -> viewModel.createVault(passwordChars) },
              onClearError = { viewModel.clearAuthError() },
            )
          }
          !uiState.isUnlocked -> {
            LockVaultScreen(
              uiState = uiState,
              onUnlockWithPassword = { passwordChars ->
                viewModel.unlockWithMasterPassword(passwordChars)
              },
              onTriggerBiometric = { startBiometricUnlock(uiState) },
              onClearError = { viewModel.clearAuthError() },
              onDismissNotice = { viewModel.clearBiometricNotice() },
            )
          }
          else -> {
            UnlockedVaultShell(
              uiState = uiState,
              viewModel = viewModel,
              onToggleBiometrics = { enable ->
                if (enable) {
                  startBiometricEnrollment()
                } else {
                  viewModel.disableBiometricUnlock(this@MainActivity)
                }
              },
              onRequestExportBiometric = { startExportBiometricReauth(uiState) },
            )
          }
        }
      }
    }
  }

  private fun startBiometricUnlock(uiState: VaultUiState) {
    if (uiState.headerState.isIntegrityTampered) {
      viewModel.showError("Vault header integrity check failed. Unlock with Master Password.")
      return
    }
    val bioWrapped = uiState.headerState.biometricWrappedVaultKey ?: return
    val cipher =
      try {
        viewModel.biometricManager.prepareDecryptCipher(bioWrapped.iv)
      } catch (_: BiometricKeyInvalidatedException) {
        viewModel.handleBiometricInvalidated(this)
        return
      } catch (e: Exception) {
        viewModel.showError(e.message ?: "Unable to start biometric unlock.")
        return
      }

    viewModel.biometricManager.authenticate(
      activity = this,
      title = "Unlock NullVault",
      subtitle = "Use your fingerprint to decrypt VaultKey",
      negativeButtonText = "Use Master Password",
      cipher = cipher,
      onSuccess = { authedCipher -> viewModel.unlockWithBiometricCipher(authedCipher) },
      onInvalidated = { viewModel.handleBiometricInvalidated(this) },
      onError = { msg -> viewModel.showError(msg) },
      onCancelled = {},
    )
  }

  private fun startBiometricEnrollment() {
    val cipher =
      try {
        viewModel.biometricManager.prepareEncryptCipher()
      } catch (e: Exception) {
        viewModel.showError(e.message ?: "Unable to initialize biometric Keystore key.")
        return
      }

    viewModel.biometricManager.authenticate(
      activity = this,
      title = "Enable Biometric Unlock",
      subtitle = "Authenticate to bind a hardware AES-256 key to your fingerprint",
      negativeButtonText = "Cancel",
      cipher = cipher,
      onSuccess = { authedCipher -> viewModel.enableBiometricUnlock(this, authedCipher) },
      onInvalidated = { viewModel.handleBiometricInvalidated(this) },
      onError = { msg -> viewModel.showError(msg) },
      onCancelled = {},
    )
  }

  private fun startExportBiometricReauth(uiState: VaultUiState) {
    val bioWrapped = uiState.headerState.biometricWrappedVaultKey ?: return
    val cipher =
      try {
        viewModel.biometricManager.prepareDecryptCipher(bioWrapped.iv)
      } catch (_: BiometricKeyInvalidatedException) {
        viewModel.handleBiometricInvalidated(this)
        viewModel.setCsvExportError("Biometrics changed. Verify with your Master Password.")
        return
      } catch (e: Exception) {
        viewModel.setCsvExportError(e.message ?: "Unable to start biometric verification.")
        return
      }

    viewModel.biometricManager.authenticate(
      activity = this,
      title = "Authorize CSV Export",
      subtitle = "Verify identity before exporting plaintext passwords",
      negativeButtonText = "Use Master Password",
      cipher = cipher,
      onSuccess = { authedCipher -> viewModel.verifyCsvExportWithBiometric(authedCipher) },
      onInvalidated = {
        viewModel.handleBiometricInvalidated(this)
        viewModel.setCsvExportError("Biometrics changed. Verify with your Master Password.")
      },
      onError = { msg -> viewModel.setCsvExportError(msg) },
      onCancelled = {},
    )
  }
}

@Composable
private fun UnlockedVaultShell(
  uiState: VaultUiState,
  viewModel: VaultViewModel,
  onToggleBiometrics: (Boolean) -> Unit,
  onRequestExportBiometric: () -> Unit,
) {
  val navController = rememberNavController()
  val backStackEntry by navController.currentBackStackEntryAsState()
  val currentDestination = backStackEntry?.destination
  val snackbarHostState = remember { SnackbarHostState() }

  LaunchedEffect(uiState.statusMessage) {
    val msg = uiState.statusMessage
    if (msg != null) {
      snackbarHostState.showSnackbar(msg)
      viewModel.clearStatusMessage()
    }
  }

  val navItems =
    listOf(
      Triple(VaultRoute, "Vault", Icons.Default.Key),
      Triple(GeneratorRoute, "Generator", Icons.Default.Password),
      Triple(SettingsRoute, "Settings", Icons.Default.Settings),
    )

  fun navigateTab(route: Any) {
    navController.navigate(route) {
      popUpTo(navController.graph.findStartDestination().id) { saveState = true }
      launchSingleTop = true
      restoreState = true
    }
  }

  BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
    val useNavRail = maxWidth >= 600.dp

    Scaffold(
      contentWindowInsets = WindowInsets(0, 0, 0, 0),
      snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
      bottomBar = {
        if (!useNavRail) {
          NavigationBar {
            navItems.forEach { (route, label, icon) ->
              val selected = currentDestination?.hasRoute(route::class) == true
              NavigationBarItem(
                selected = selected,
                onClick = { navigateTab(route) },
                icon = { Icon(imageVector = icon, contentDescription = label) },
                label = { Text(label) },
                modifier = Modifier.testTag("nav_${label.lowercase()}"),
              )
            }
          }
        }
      },
    ) { innerPadding ->
      Row(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
        if (useNavRail) {
          NavigationRail {
            navItems.forEach { (route, label, icon) ->
              val selected = currentDestination?.hasRoute(route::class) == true
              NavigationRailItem(
                selected = selected,
                onClick = { navigateTab(route) },
                icon = { Icon(imageVector = icon, contentDescription = label) },
                label = { Text(label) },
                modifier = Modifier.testTag("rail_${label.lowercase()}"),
              )
            }
          }
        }

        NavHost(
          navController = navController,
          startDestination = VaultRoute,
          modifier = Modifier.fillMaxSize(),
        ) {
          composable<VaultRoute> {
            VaultScreen(
              uiState = uiState,
              onSearchQueryChange = { viewModel.updateSearchQuery(it) },
              onSaveEntry = { existingId, title, pkgOrDomain, user, passChars, notes ->
                viewModel.saveEntry(existingId, title, pkgOrDomain, user, passChars, notes)
              },
              onDeleteEntry = { viewModel.deleteEntry(it) },
              onCopyUsername = { value -> viewModel.copySensitive("Username", value) },
              onCopyPassword = { entry -> viewModel.copyEntryPassword(entry) },
              onClearClipboard = { viewModel.clearClipboardNow() },
              onLockVault = { viewModel.lockNow() },
            )
          }
          composable<GeneratorRoute> {
            GeneratorScreen(
              uiState = uiState,
              onOptionsChange = { viewModel.updateGeneratorOptions(it) },
              onRegenerate = { viewModel.regeneratePassword() },
              onCopyPassword = { viewModel.copySensitive("Password", it) },
            )
          }
          composable<SettingsRoute> {
            SettingsScreen(
              uiState = uiState,
              onToggleBiometrics = onToggleBiometrics,
              onChangeMasterPassword = { cur, next, onDone ->
                viewModel.changeMasterPassword(cur, next, onDone)
              },
              onAutoLockTimeoutChange = { viewModel.setAutoLockTimeoutSeconds(it) },
              onClipboardTimeoutChange = { viewModel.setClipboardTimeoutSeconds(it) },
              onDynamicColorChange = { viewModel.setDynamicColorEnabled(it) },
              onImportCsvUri = { context, uri -> viewModel.inspectCsvImportUri(context, uri) },
              onBeforeLaunchSafPicker = { viewModel.beginSafDocumentPicker() },
              onConfirmCsvImport = { strategy -> viewModel.confirmCsvImport(strategy) },
              onDismissCsvImportPreview = { viewModel.dismissCsvImportPreview() },
              onRequestCsvExport = { viewModel.requestCsvExport() },
              onAcknowledgeCsvExportWarning = { viewModel.acknowledgeCsvExportWarning() },
              onVerifyCsvExportPassword = { viewModel.verifyCsvExportWithPassword(it) },
              onVerifyCsvExportBiometric = onRequestExportBiometric,
              onClearCsvExportError = { viewModel.clearCsvExportError() },
              onCompleteCsvExportUri = { context, uri -> viewModel.completeCsvExportToUri(context, uri) },
              onCancelCsvExport = { viewModel.cancelCsvExport() },
            )
          }
        }
      }
    }
  }
}
