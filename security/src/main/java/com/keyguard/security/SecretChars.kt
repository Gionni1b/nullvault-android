package com.keyguard.security

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.util.Arrays

/**
 * Wipeable character buffer wrapper for in-memory credentials.
 * Minimizes immutable JVM String allocations across cryptographic, storage, clipboard,
 * CSV streaming, and Autofill boundaries.
 */
class SecretChars(rawChars: CharArray) : AutoCloseable {
  private var buffer: CharArray = rawChars.copyOf()
  @Volatile private var wiped = false

  val length: Int
    get() = if (wiped) 0 else buffer.size

  fun isEmpty(): Boolean = length == 0

  fun isNotEmpty(): Boolean = length > 0

  fun copyChars(): CharArray {
    checkNotWiped()
    return buffer.copyOf()
  }

  fun <T> useChars(block: (CharArray) -> T): T {
    checkNotWiped()
    val copy = buffer.copyOf()
    return try {
      block(copy)
    } finally {
      AesGcmCipher.wipe(copy)
    }
  }

  fun toUtf8Bytes(): ByteArray {
    checkNotWiped()
    val charBuffer = CharBuffer.wrap(buffer)
    val encoder =
      Charsets.UTF_8.newEncoder()
        .onMalformedInput(CodingErrorAction.REPLACE)
        .onUnmappableCharacter(CodingErrorAction.REPLACE)
    val byteBuffer: ByteBuffer = encoder.encode(charBuffer)
    val bytes = ByteArray(byteBuffer.remaining())
    byteBuffer.get(bytes)
    if (byteBuffer.hasArray()) {
      Arrays.fill(byteBuffer.array(), 0.toByte())
    }
    return bytes
  }

  fun contentEquals(other: CharArray): Boolean {
    if (wiped) return false
    return buffer.contentEquals(other)
  }

  fun copy(): SecretChars {
    checkNotWiped()
    return SecretChars(buffer)
  }

  fun wipe() {
    if (!wiped) {
      AesGcmCipher.wipe(buffer)
      buffer = CharArray(0)
      wiped = true
    }
  }

  override fun close() {
    wipe()
  }

  private fun checkNotWiped() {
    check(!wiped) { "SecretChars buffer has already been wiped." }
  }

  companion object {
    fun wrap(chars: CharArray): SecretChars = SecretChars(chars)

    fun fromCharSequence(sequence: CharSequence): SecretChars {
      val chars = CharArray(sequence.length) { idx -> sequence[idx] }
      return try {
        SecretChars(chars)
      } finally {
        AesGcmCipher.wipe(chars)
      }
    }

    fun fromUtf8Bytes(bytes: ByteArray): SecretChars {
      val byteBuffer = ByteBuffer.wrap(bytes)
      val decoder =
        Charsets.UTF_8.newDecoder()
          .onMalformedInput(CodingErrorAction.REPLACE)
          .onUnmappableCharacter(CodingErrorAction.REPLACE)
      val charBuffer = decoder.decode(byteBuffer)
      val chars = CharArray(charBuffer.remaining())
      charBuffer.get(chars)
      if (charBuffer.hasArray()) {
        Arrays.fill(charBuffer.array(), '\u0000')
      }
      return try {
        SecretChars(chars)
      } finally {
        AesGcmCipher.wipe(chars)
      }
    }
  }
}
