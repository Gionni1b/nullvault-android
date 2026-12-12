package com.keyguard.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import com.keyguard.data.AutofillMatchingPolicy
import com.keyguard.data.KeyGuardGraph
import com.keyguard.security.AesGcmCipher
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class KeyGuardAutofillService : AutofillService() {

  private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
  private val requestCounter = AtomicInteger(100)

  override fun onDestroy() {
    serviceScope.cancel()
    super.onDestroy()
  }

  override fun onFillRequest(
    request: FillRequest,
    cancellationSignal: CancellationSignal,
    callback: FillCallback,
  ) {
    val latestContext = request.fillContexts.lastOrNull()
    if (latestContext == null) {
      callback.onSuccess(null)
      return
    }

    val parsed = AssistStructureParser.parse(latestContext.structure)
    if (!parsed.hasFillableFields) {
      callback.onSuccess(null)
      return
    }

    // Never offer autofill inside NullVault itself.
    if (parsed.packageName == packageName) {
      callback.onSuccess(null)
      return
    }

    val job =
      serviceScope.launch {
        try {
          val container = KeyGuardGraph.get(applicationContext)
          val repo = container.vaultRepository
          val header = repo.getHeader()
          if (!header.isInitialized) {
            callback.onSuccess(null)
            return@launch
          }

          if (container.sessionKeyHolder.hasKey()) {
            val matches =
              repo.findMatchingEntries(
                packageName = parsed.packageName,
                webDomain = parsed.webDomain,
              )
            val response =
              AutofillResponseFactory.buildFillResponse(
                context = applicationContext,
                parsed = parsed,
                entries = matches,
              )
            callback.onSuccess(response)
          } else {
            val unlockIntent =
              Intent(applicationContext, AutofillUnlockActivity::class.java).apply {
                putExtra(AutofillUnlockActivity.EXTRA_MODE, AutofillUnlockActivity.MODE_FILL)
              }
            val flags =
              if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
              } else {
                PendingIntent.FLAG_UPDATE_CURRENT
              }
            val pendingIntent =
              PendingIntent.getActivity(
                applicationContext,
                requestCounter.incrementAndGet(),
                unlockIntent,
                flags,
              )
            val lockedResponse =
              AutofillResponseFactory.buildLockedResponse(
                context = applicationContext,
                parsed = parsed,
                authIntentSender = pendingIntent.intentSender,
              )
            callback.onSuccess(lockedResponse)
          }
        } catch (e: Exception) {
          callback.onFailure(e.message ?: "NullVault autofill failed")
        }
      }

    cancellationSignal.setOnCancelListener { job.cancel() }
  }

  override fun onSaveRequest(
    request: SaveRequest,
    callback: SaveCallback,
  ) {
    val structures = request.fillContexts.map { it.structure }
    val parsed = AssistStructureParser.parseMultiple(structures)
    val password = parsed.passwordValue?.takeIf { it.isNotEmpty() }
    if (password == null) {
      callback.onSuccess()
      return
    }

    val username = parsed.usernameValue.orEmpty()
    val target =
      AutofillMatchingPolicy.resolveTargetIdentifier(
        packageName = parsed.packageName,
        webDomain = parsed.webDomain,
        browserTrustOverride = { pkg ->
          AutofillMatchingPolicy.isVerifiedBrowserOnDevice(applicationContext, pkg)
        },
      )
    if (target.isBlank()) {
      callback.onSuccess()
      return
    }
    val title = deriveTitle(target)
    val passwordChars = password.toCharArray()

    serviceScope.launch {
      var wipedByCallee = false
      try {
        val container = KeyGuardGraph.get(applicationContext)
        val repo = container.vaultRepository
        if (!repo.getHeader().isInitialized) {
          callback.onFailure("Set up NullVault before saving credentials.")
          return@launch
        }

        if (container.sessionKeyHolder.hasKey()) {
          val saved =
            repo.saveOrUpdateAutofillCredential(
              title = title,
              packageOrDomain = target,
              username = username,
              passwordChars = passwordChars,
            )
          wipedByCallee = true
          if (saved) {
            callback.onSuccess()
          } else {
            // Vault locked concurrently during save; fall back cleanly without a raw Intent secret.
            launchSaveUnlockActivity(callback, title, target, username, password.toCharArray())
          }
        } else {
          launchSaveUnlockActivity(callback, title, target, username, passwordChars)
          wipedByCallee = true
        }
      } catch (e: Exception) {
        callback.onFailure(e.message ?: "Failed to save credential")
      } finally {
        if (!wipedByCallee) {
          AesGcmCipher.wipe(passwordChars)
        }
      }
    }
  }

  private fun launchSaveUnlockActivity(
    callback: SaveCallback,
    title: String,
    target: String,
    username: String,
    passwordChars: CharArray,
  ) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      val token =
        PendingAutofillSaveStore.put(
          title = title,
          target = target,
          username = username,
          passwordChars = passwordChars,
        )
      val saveIntent =
        Intent(applicationContext, AutofillUnlockActivity::class.java).apply {
          putExtra(AutofillUnlockActivity.EXTRA_MODE, AutofillUnlockActivity.MODE_SAVE)
          putExtra(AutofillUnlockActivity.EXTRA_SAVE_TOKEN, token)
        }
      val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
      val pendingIntent =
        PendingIntent.getActivity(
          applicationContext,
          requestCounter.incrementAndGet(),
          saveIntent,
          flags,
        )
      callback.onSuccess(pendingIntent.intentSender)
    } else {
      AesGcmCipher.wipe(passwordChars)
      callback.onFailure("Unlock NullVault first to save credentials.")
    }
  }

  private fun deriveTitle(target: String): String {
    val cleaned =
      target
        .removePrefix("https://")
        .removePrefix("http://")
        .removePrefix("www.")
        .substringBefore('/')
    return cleaned.substringBefore('.').replaceFirstChar { it.uppercase() }.ifBlank { "Saved Login" }
  }
}
