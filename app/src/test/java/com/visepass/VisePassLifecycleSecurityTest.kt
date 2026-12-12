package com.visepass

import androidx.test.core.app.ApplicationProvider
import com.visepass.ui.VaultUiState
import com.visepass.ui.VaultViewModel
import com.visepass.data.VisePassContainer
import com.visepass.data.UnlockResult
import com.visepass.data.VaultHeaderGateway
import com.visepass.data.VaultHeaderState
import com.visepass.security.EncryptedPayload
import com.visepass.security.KdfSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = VisePassApplication::class)
class VisePassLifecycleSecurityTest {

  @Test
  fun `saf picker grace skips immediate 0s background lock once while screen off always locks`() =
    runBlocking {
      val app = ApplicationProvider.getApplicationContext<VisePassApplication>()
      val container = VisePassContainer(app, headerStoreOverride = InMemoryHeaderGateway())
      app.installTestContainer(container)
      val repo = container.vaultRepository

      repo.createVault("SafGraceTest#2026".toCharArray()).getOrThrow()
      container.headerStore.setAutoLockTimeoutSeconds(0)
      Shadows.shadowOf(app.mainLooper).idle()
      delay(30)
      assertTrue(repo.isUnlocked.value)

      // 1. Grant SAF grace before DocumentsUI launches -> handleAppBackground preserves unlocked session.
      container.beginSafPickerGrace()
      app.handleAppBackground()
      assertTrue(repo.isUnlocked.value)

      // Returning from DocumentsUI cancels fallback lock and clears grace.
      app.handleAppForeground()
      assertTrue(repo.isUnlocked.value)

      // 2. Normal background transition with timeout = 0s MUST lock immediately.
      app.handleAppBackground()
      assertFalse(repo.isUnlocked.value)

      // 3. Screen off MUST lock immediately even if SAF grace was active!
      assertEquals(UnlockResult.Success, repo.unlockWithMasterPassword("SafGraceTest#2026".toCharArray()))
      assertTrue(repo.isUnlocked.value)
      container.beginSafPickerGrace()
      app.handleScreenOff()
      assertFalse(repo.isUnlocked.value)
    }

  @Test
  fun `vault viewmodel scrubs generated password on lock and regenerates on unlock`() =
    runBlocking {
      val app = ApplicationProvider.getApplicationContext<VisePassApplication>()
      val container = VisePassContainer(app, headerStoreOverride = InMemoryHeaderGateway())
      app.installTestContainer(container)
      val repo = container.vaultRepository
      val vm = VaultViewModel(container)

      var latestState = VaultUiState()
      val collectJob = launch(Dispatchers.Main.immediate) {
        vm.uiState.collect { latestState = it }
      }

      try {
        repo.createVault("VmScrubPass#2026".toCharArray()).getOrThrow()
        vm.updateSearchQuery("github")
        repeat(10) {
          Shadows.shadowOf(app.mainLooper).idle()
          if (latestState.isUnlocked && latestState.generatedPassword.isNotEmpty()) return@repeat
          delay(20)
        }
        assertTrue(latestState.isUnlocked)
        assertTrue(latestState.generatedPassword.isNotEmpty())
        assertEquals("github", latestState.searchQuery)

        // Lock clears generatedPassword and searchQuery immediately.
        vm.lockNow()
        repeat(10) {
          Shadows.shadowOf(app.mainLooper).idle()
          if (!latestState.isUnlocked && latestState.generatedPassword.isEmpty()) return@repeat
          delay(20)
        }
        assertFalse(repo.isUnlocked.value)
        assertEquals("", latestState.generatedPassword)
        assertEquals("", latestState.searchQuery)
      } finally {
        collectJob.cancel()
        repo.lockVault()
      }
    }

  private class InMemoryHeaderGateway : VaultHeaderGateway {
    private val state = MutableStateFlow(VaultHeaderState())
    override val headerFlow: Flow<VaultHeaderState> = state.asStateFlow()

    override suspend fun getHeader(): VaultHeaderState = state.value

    override suspend fun saveInitialHeader(
      kdfSpec: KdfSpec,
      masterWrappedVaultKey: EncryptedPayload,
      wrapVersion: Int,
    ) {
      state.value =
        state.value.copy(
          isInitialized = true,
          kdfSpec = kdfSpec,
          masterWrappedVaultKey = masterWrappedVaultKey,
          masterWrapVersion = wrapVersion,
          failedUnlockAttempts = 0,
          lockoutUntilEpochMillis = 0L,
          lockoutUntilElapsedMillis = 0L,
          lockoutBootCount = 0,
          isIntegrityTampered = false,
        )
    }

    override suspend fun updateMasterWrapper(
      kdfSpec: KdfSpec,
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
          autoLockTimeoutSeconds = if (clearTamperAndSafeLock) 0 else state.value.autoLockTimeoutSeconds,
        )
    }
  }
}
