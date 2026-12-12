package com.visepass

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.visepass.autofill.PendingAutofillSaveStore
import com.visepass.data.VisePassContainer
import com.visepass.data.VisePassGraph
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class VisePassApplication : Application() {

  lateinit var container: VisePassContainer
    private set

  private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
  private var autoLockJob: Job? = null
  private var headerCollectorJob: Job? = null
  @Volatile private var autoLockTimeoutSeconds: Int = 0

  private val screenOffReceiver =
    object : BroadcastReceiver() {
      override fun onReceive(context: Context?, intent: Intent?) {
        if (intent?.action == Intent.ACTION_SCREEN_OFF) {
          handleScreenOff()
        }
      }
    }

  override fun onCreate() {
    super.onCreate()
    container = VisePassGraph.get(this)

    observeHeader(container)

    ContextCompat.registerReceiver(
      this,
      screenOffReceiver,
      IntentFilter(Intent.ACTION_SCREEN_OFF),
      ContextCompat.RECEIVER_NOT_EXPORTED,
    )

    ProcessLifecycleOwner.get().lifecycle.addObserver(
      object : DefaultLifecycleObserver {
        override fun onStart(owner: LifecycleOwner) {
          handleAppForeground()
        }

        override fun onStop(owner: LifecycleOwner) {
          handleAppBackground()
        }
      },
    )
  }

  private fun observeHeader(targetContainer: VisePassContainer) {
    headerCollectorJob?.cancel()
    headerCollectorJob =
      appScope.launch {
        targetContainer.vaultRepository.headerFlow.collect { header ->
          autoLockTimeoutSeconds = header.autoLockTimeoutSeconds
        }
      }
  }

  internal fun installTestContainer(testContainer: VisePassContainer) {
    autoLockJob?.cancel()
    autoLockJob = null
    container = testContainer
    observeHeader(testContainer)
  }

  internal fun handleAppForeground() {
    autoLockJob?.cancel()
    autoLockJob = null
    container.clearSafPickerGrace()
  }

  internal fun handleAppBackground() {
    val timeout = autoLockTimeoutSeconds
    val safGraceActive = container.consumeSafPickerGrace()
    autoLockJob?.cancel()

    if (safGraceActive) {
      val fallbackDelayMs = maxOf(timeout * 1_000L, VisePassContainer.SAF_PICKER_GRACE_WINDOW_MS)
      autoLockJob =
        appScope.launch {
          delay(fallbackDelayMs)
          lockAndScrub()
        }
    } else if (timeout <= 0) {
      lockAndScrub()
    } else {
      autoLockJob =
        appScope.launch {
          delay(timeout * 1_000L)
          lockAndScrub()
        }
    }
  }

  internal fun handleScreenOff() {
    autoLockJob?.cancel()
    autoLockJob = null
    container.clearSafPickerGrace()
    lockAndScrub()
  }

  private fun lockAndScrub() {
    container.vaultRepository.lockVault()
    PendingAutofillSaveStore.clearAll()
  }
}
