package com.keyguard.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class ClipboardClearStatus(
  val label: String,
  val remainingSeconds: Int,
  val totalSeconds: Int,
)

class SecureClipboardManager(context: Context) {

  private val clipboardManager =
    context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

  private var clearJob: Job? = null
  private val _clearStatus = MutableStateFlow<ClipboardClearStatus?>(null)
  val clearStatus: StateFlow<ClipboardClearStatus?> = _clearStatus.asStateFlow()

  fun copySensitive(label: String, secret: CharArray, timeoutSeconds: Int) {
    try {
      val clip = ClipData.newPlainText(label, java.nio.CharBuffer.wrap(secret))
      clip.description.extras =
        PersistableBundle().apply {
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
          } else {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
          }
        }
      clipboardManager.setPrimaryClip(clip)

      val safeTimeout = timeoutSeconds.coerceAtLeast(5)
      scheduleAutoClear(label = label, timeoutSeconds = safeTimeout)
    } finally {
      AesGcmCipher.wipe(secret)
    }
  }

  fun copySensitive(label: String, secret: SecretChars, timeoutSeconds: Int) {
    secret.useChars { copy ->
      copySensitive(label = label, secret = copy, timeoutSeconds = timeoutSeconds)
    }
  }

  fun copySensitive(label: String, secret: String, timeoutSeconds: Int) {
    val chars = secret.toCharArray()
    copySensitive(label = label, secret = chars, timeoutSeconds = timeoutSeconds)
  }

  fun clearNow() {
    clearJob?.cancel()
    clearJob = null
    _clearStatus.value = null
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      runCatching { clipboardManager.clearPrimaryClip() }
    } else {
      runCatching { clipboardManager.setPrimaryClip(ClipData.newPlainText("", "")) }
    }
  }

  private fun scheduleAutoClear(label: String, timeoutSeconds: Int) {
    clearJob?.cancel()
    clearJob =
      scope.launch {
        for (remaining in timeoutSeconds downTo 1) {
          _clearStatus.value =
            ClipboardClearStatus(
              label = label,
              remainingSeconds = remaining,
              totalSeconds = timeoutSeconds,
            )
          delay(1_000L)
        }
        clearNow()
      }
  }
}
