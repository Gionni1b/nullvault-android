package com.keyguard.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

interface HeaderIntegritySigner {
  fun sign(canonicalData: ByteArray): ByteArray

  fun verify(canonicalData: ByteArray, mac: ByteArray): Boolean
}

/**
 * Pure-JVM HMAC-SHA256 signer primarily for deterministic unit testing and fallback verification.
 */
class HmacHeaderIntegritySigner(secretKeyBytes: ByteArray) : HeaderIntegritySigner {
  private val keySpec = SecretKeySpec(secretKeyBytes.copyOf(), ALGORITHM)

  override fun sign(canonicalData: ByteArray): ByteArray {
    val mac = Mac.getInstance(ALGORITHM)
    mac.init(keySpec)
    return mac.doFinal(canonicalData)
  }

  override fun verify(canonicalData: ByteArray, mac: ByteArray): Boolean {
    if (mac.isEmpty()) return false
    val expected = sign(canonicalData)
    return MessageDigest.isEqual(expected, mac)
  }

  companion object {
    private const val ALGORITHM = "HmacSHA256"
  }
}

/**
 * Protects DataStore header metadata (KDF parameters, auto-lock timers, biometric flag,
 * and failed-attempt counters) against unauthorized tampering using an Android Keystore
 * HMAC-SHA256 key that remains accessible prior to user unlock.
 */
class AndroidKeystoreHeaderIntegritySigner : HeaderIntegritySigner {

  companion object {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEYSTORE_ALIAS = "keyguard_header_hmac_v1"
    private const val HMAC_ALGORITHM = KeyProperties.KEY_ALGORITHM_HMAC_SHA256
  }

  override fun sign(canonicalData: ByteArray): ByteArray {
    val key = getOrCreateKey()
    val mac = Mac.getInstance(HMAC_ALGORITHM)
    mac.init(key)
    return mac.doFinal(canonicalData)
  }

  override fun verify(canonicalData: ByteArray, mac: ByteArray): Boolean {
    if (mac.isEmpty()) return false
    return try {
      val key = getExistingKey() ?: return false
      val macEngine = Mac.getInstance(HMAC_ALGORITHM)
      macEngine.init(key)
      val expected = macEngine.doFinal(canonicalData)
      MessageDigest.isEqual(expected, mac)
    } catch (_: Exception) {
      false
    }
  }

  private fun getExistingKey(): SecretKey? {
    val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    return keyStore.getKey(KEYSTORE_ALIAS, null) as? SecretKey
  }

  private fun getOrCreateKey(): SecretKey {
    getExistingKey()?.let { return it }

    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      try {
        generateHmacKey(useStrongBox = true)
      } catch (_: Exception) {
        // Fallback cleanly to TEE if StrongBox is absent or rejects HMAC-SHA256 key generation.
        generateHmacKey(useStrongBox = false)
      }
    } else {
      generateHmacKey(useStrongBox = false)
    }
  }

  private fun generateHmacKey(useStrongBox: Boolean): SecretKey {
    val keyGenerator = KeyGenerator.getInstance(HMAC_ALGORITHM, KEYSTORE_PROVIDER)
    val builder =
      KeyGenParameterSpec.Builder(
          KEYSTORE_ALIAS,
          KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
        .setKeySize(256)
        .setUserAuthenticationRequired(false)

    if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      builder.setIsStrongBoxBacked(true)
    }

    keyGenerator.init(builder.build())
    return keyGenerator.generateKey()
  }
}
