package com.visepass.security

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Holds the decrypted 256-bit VaultKey strictly in volatile RAM while the vault is unlocked.
 * All callers receive a defensive copy that is immediately wiped via Arrays.fill after use,
 * and locking wipes the primary buffer immediately.
 */
class SessionKeyHolder {
  private val lock = Any()
  private var vaultKey: ByteArray? = null

  private val _isUnlocked = MutableStateFlow(false)
  val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

  fun unlock(rawVaultKey: ByteArray) {
    require(rawVaultKey.size == AesGcmCipher.KEY_BYTES) {
      "VaultKey must be ${AesGcmCipher.KEY_BYTES} bytes"
    }
    val keyCopy = rawVaultKey.copyOf()
    synchronized(lock) {
      AesGcmCipher.wipe(vaultKey)
      vaultKey = keyCopy
      _isUnlocked.value = true
    }
  }

  fun lock() {
    synchronized(lock) {
      AesGcmCipher.wipe(vaultKey)
      vaultKey = null
      _isUnlocked.value = false
    }
  }

  fun <T> withVaultKey(block: (ByteArray) -> T): T? {
    val keyCopy =
      synchronized(lock) {
        vaultKey?.copyOf()
      } ?: return null

    return try {
      block(keyCopy)
    } finally {
      AesGcmCipher.wipe(keyCopy)
    }
  }

  fun hasKey(): Boolean = synchronized(lock) { vaultKey != null }
}
