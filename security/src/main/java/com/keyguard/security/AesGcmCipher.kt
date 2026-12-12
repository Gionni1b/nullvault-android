package com.keyguard.security

import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class EncryptedPayload(
  val iv: ByteArray,
  val ciphertextWithTag: ByteArray,
) {
  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is EncryptedPayload) return false
    return iv.contentEquals(other.iv) && ciphertextWithTag.contentEquals(other.ciphertextWithTag)
  }

  override fun hashCode(): Int = 31 * iv.contentHashCode() + ciphertextWithTag.contentHashCode()
}

object AesGcmCipher {
  const val KEY_BYTES = 32
  const val GCM_IV_BYTES = 12
  const val GCM_TAG_BITS = 128

  private const val TRANSFORMATION = "AES/GCM/NoPadding"
  private val secureRandom = SecureRandom()

  fun generateVaultKey(): ByteArray =
    ByteArray(KEY_BYTES).apply { secureRandom.nextBytes(this) }

  fun generateRandomBytes(length: Int): ByteArray =
    ByteArray(length).apply { secureRandom.nextBytes(this) }

  fun encrypt(
    keyBytes: ByteArray,
    plaintext: ByteArray,
    aad: ByteArray? = null,
  ): EncryptedPayload {
    require(keyBytes.size == KEY_BYTES) { "Expected 256-bit key ($KEY_BYTES bytes)" }
    val iv = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
    val cipher = Cipher.getInstance(TRANSFORMATION)
    val keySpec = SecretKeySpec(keyBytes, "AES")
    val gcmSpec = GCMParameterSpec(GCM_TAG_BITS, iv)
    cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec)
    if (aad != null && aad.isNotEmpty()) {
      cipher.updateAAD(aad)
    }
    val ciphertext = cipher.doFinal(plaintext)
    return EncryptedPayload(iv = iv, ciphertextWithTag = ciphertext)
  }

  fun decrypt(
    keyBytes: ByteArray,
    payload: EncryptedPayload,
    aad: ByteArray? = null,
  ): ByteArray {
    require(keyBytes.size == KEY_BYTES) { "Expected 256-bit key ($KEY_BYTES bytes)" }
    require(payload.iv.size == GCM_IV_BYTES) { "Expected 96-bit GCM IV ($GCM_IV_BYTES bytes)" }
    val cipher = Cipher.getInstance(TRANSFORMATION)
    val keySpec = SecretKeySpec(keyBytes, "AES")
    val gcmSpec = GCMParameterSpec(GCM_TAG_BITS, payload.iv)
    cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec)
    if (aad != null && aad.isNotEmpty()) {
      cipher.updateAAD(aad)
    }
    return cipher.doFinal(payload.ciphertextWithTag)
  }

  fun wipe(vararg arrays: ByteArray?) {
    for (array in arrays) {
      if (array != null) {
        Arrays.fill(array, 0.toByte())
      }
    }
  }

  fun wipe(vararg arrays: CharArray?) {
    for (array in arrays) {
      if (array != null) {
        Arrays.fill(array, '\u0000')
      }
    }
  }
}
