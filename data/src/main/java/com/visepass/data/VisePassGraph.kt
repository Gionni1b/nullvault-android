package com.visepass.data

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import androidx.room.Room
import com.visepass.security.Argon2idKeyDerivationEngine
import com.visepass.security.KeyDerivationEngine
import com.visepass.security.KeystoreBiometricManager
import com.visepass.security.SecureClipboardManager
import com.visepass.security.SessionKeyHolder

class VisePassContainer(
  context: Context,
  headerStoreOverride: VaultHeaderGateway? = null,
) {
  private val appContext = context.applicationContext

  val sessionKeyHolder = SessionKeyHolder()
  val kdfEngine: KeyDerivationEngine = Argon2idKeyDerivationEngine()
  val biometricManager = KeystoreBiometricManager()
  val clipboardManager = SecureClipboardManager(appContext)
  val headerStore: VaultHeaderGateway = headerStoreOverride ?: VaultHeaderStore(appContext)

  @Volatile private var safGraceDeadlineElapsedMs: Long = 0L

  val database: VaultDatabase =
    Room.databaseBuilder(
        appContext,
        VaultDatabase::class.java,
        "visepass_vault.db",
      )
      .addMigrations(*VaultDatabase.MIGRATIONS)
      .build()

  val vaultRepository =
    VaultRepository(
      vaultDao = database.vaultDao(),
      headerStore = headerStore,
      kdfEngine = kdfEngine,
      sessionKeyHolder = sessionKeyHolder,
      biometricManager = biometricManager,
      clockMillis = { System.currentTimeMillis() },
      elapsedClockMillis = { SystemClock.elapsedRealtime() },
      bootCountProvider = { readDeviceBootCount(appContext) },
      verifiedBrowserChecker = { pkg ->
        AutofillMatchingPolicy.isVerifiedBrowserOnDevice(appContext, pkg)
      },
    )

  /**
   * Grants a bounded one-shot background grace period strictly while an Android SAF
   * system document picker (`OpenDocument` / `CreateDocument`) is open.
   */
  fun beginSafPickerGrace(windowMs: Long = SAF_PICKER_GRACE_WINDOW_MS) {
    val now = SystemClock.elapsedRealtime()
    safGraceDeadlineElapsedMs = now + windowMs.coerceIn(1_000L, SAF_PICKER_GRACE_WINDOW_MS)
  }

  /**
   * Consumes any active SAF picker grace flag, returning true if the current background
   * transition occurred within an active SAF picker window.
   */
  fun consumeSafPickerGrace(): Boolean {
    val deadline = safGraceDeadlineElapsedMs
    safGraceDeadlineElapsedMs = 0L
    if (deadline <= 0L) return false
    return SystemClock.elapsedRealtime() <= deadline
  }

  fun clearSafPickerGrace() {
    safGraceDeadlineElapsedMs = 0L
  }

  private fun readDeviceBootCount(context: Context): Int {
    return runCatching {
      Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
    }.getOrDefault(0)
  }

  companion object {
    const val SAF_PICKER_GRACE_WINDOW_MS = 120_000L
  }
}

object VisePassGraph {
  @Volatile private var instance: VisePassContainer? = null

  fun get(context: Context): VisePassContainer {
    return instance
      ?: synchronized(this) {
        instance ?: VisePassContainer(context.applicationContext).also { instance = it }
      }
  }
}
