package com.visepass.security

import com.lambdapioneer.argon2kt.Argon2Kt
import com.lambdapioneer.argon2kt.Argon2Mode
import com.lambdapioneer.argon2kt.Argon2Version
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.util.Arrays
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

enum class KdfAlgorithm {
  ARGON2ID,
  PBKDF2_HMAC_SHA256,
}

data class KdfSpec(
  val algorithm: KdfAlgorithm,
  val salt: ByteArray,
  val memoryKiB: Int,
  val iterations: Int,
  val parallelism: Int,
) {
  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is KdfSpec) return false
    return algorithm == other.algorithm &&
      salt.contentEquals(other.salt) &&
      memoryKiB == other.memoryKiB &&
      iterations == other.iterations &&
      parallelism == other.parallelism
  }

  override fun hashCode(): Int {
    var result = algorithm.hashCode()
    result = 31 * result + salt.contentHashCode()
    result = 31 * result + memoryKiB
    result = 31 * result + iterations
    result = 31 * result + parallelism
    return result
  }
}

data class DerivedKeyResult(
  val keyBytes: ByteArray,
  val spec: KdfSpec,
) {
  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is DerivedKeyResult) return false
    return keyBytes.contentEquals(other.keyBytes) && spec == other.spec
  }

  override fun hashCode(): Int = 31 * keyBytes.contentHashCode() + spec.hashCode()
}

interface KeyDerivationEngine {
  suspend fun deriveNewKey(password: CharArray): DerivedKeyResult

  suspend fun deriveKey(password: CharArray, spec: KdfSpec): ByteArray
}

class Argon2idKeyDerivationEngine(
  private val argon2Hasher: (ByteArray, ByteArray, Int, Int, Int) -> ByteArray = ::defaultArgon2Hash,
) : KeyDerivationEngine {

  companion object {
    const val DEFAULT_SALT_BYTES = 16
    const val DERIVED_KEY_BYTES = 32
    const val ARGON2_MEMORY_KIB = 65_536
    const val ARGON2_ITERATIONS = 3
    const val ARGON2_PARALLELISM = 1
    const val PBKDF2_ITERATIONS = 600_000
    private const val PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256"

    fun isNativeArgon2Available(): Boolean {
      return runCatching {
        Argon2Kt()
        true
      }.getOrDefault(false)
    }

    private fun defaultArgon2Hash(
      passwordBytes: ByteArray,
      salt: ByteArray,
      memoryKiB: Int,
      iterations: Int,
      parallelism: Int,
    ): ByteArray {
      val argon2Kt = Argon2Kt()
      val result =
        argon2Kt.hash(
          mode = Argon2Mode.ARGON2_ID,
          password = passwordBytes,
          salt = salt,
          tCostInIterations = iterations,
          mCostInKibibyte = memoryKiB,
          parallelism = parallelism,
          hashLengthInBytes = DERIVED_KEY_BYTES,
          version = Argon2Version.V13,
        )
      return result.rawHashAsByteArray().copyOf(DERIVED_KEY_BYTES)
    }
  }

  override suspend fun deriveNewKey(password: CharArray): DerivedKeyResult =
    withContext(Dispatchers.Default) {
      val salt = AesGcmCipher.generateRandomBytes(DEFAULT_SALT_BYTES)
      try {
        val key =
          deriveWithArgon2id(
            password = password,
            salt = salt,
            memoryKiB = ARGON2_MEMORY_KIB,
            iterations = ARGON2_ITERATIONS,
            parallelism = ARGON2_PARALLELISM,
          )
        DerivedKeyResult(
          keyBytes = key,
          spec =
            KdfSpec(
              algorithm = KdfAlgorithm.ARGON2ID,
              salt = salt,
              memoryKiB = ARGON2_MEMORY_KIB,
              iterations = ARGON2_ITERATIONS,
              parallelism = ARGON2_PARALLELISM,
            ),
        )
      } catch (_: LinkageError) {
        val key =
          deriveWithPbkdf2(
            password = password,
            salt = salt,
            iterations = PBKDF2_ITERATIONS,
          )
        DerivedKeyResult(
          keyBytes = key,
          spec =
            KdfSpec(
              algorithm = KdfAlgorithm.PBKDF2_HMAC_SHA256,
              salt = salt,
              memoryKiB = 0,
              iterations = PBKDF2_ITERATIONS,
              parallelism = 1,
            ),
        )
      } catch (oom: OutOfMemoryError) {
        throw IllegalStateException(
          "Insufficient memory to initialize Argon2id (64 MiB required). Close other apps and try again.",
          oom,
        )
      }
    }

  override suspend fun deriveKey(password: CharArray, spec: KdfSpec): ByteArray =
    withContext(Dispatchers.Default) {
      when (spec.algorithm) {
        KdfAlgorithm.ARGON2ID ->
          deriveWithArgon2id(
            password = password,
            salt = spec.salt,
            memoryKiB = spec.memoryKiB,
            iterations = spec.iterations,
            parallelism = spec.parallelism,
          )
        KdfAlgorithm.PBKDF2_HMAC_SHA256 ->
          deriveWithPbkdf2(
            password = password,
            salt = spec.salt,
            iterations = spec.iterations,
          )
      }
    }

  private fun deriveWithArgon2id(
    password: CharArray,
    salt: ByteArray,
    memoryKiB: Int,
    iterations: Int,
    parallelism: Int,
  ): ByteArray {
    val passwordBytes = charArrayToUtf8Bytes(password)
    try {
      return argon2Hasher(passwordBytes, salt, memoryKiB, iterations, parallelism)
    } finally {
      AesGcmCipher.wipe(passwordBytes)
    }
  }

  private fun deriveWithPbkdf2(
    password: CharArray,
    salt: ByteArray,
    iterations: Int,
  ): ByteArray {
    val pbeSpec = PBEKeySpec(password, salt, iterations, DERIVED_KEY_BYTES * 8)
    try {
      val factory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM)
      return factory.generateSecret(pbeSpec).encoded
    } finally {
      pbeSpec.clearPassword()
    }
  }

  private fun charArrayToUtf8Bytes(chars: CharArray): ByteArray {
    val charBuffer = CharBuffer.wrap(chars)
    val encoder =
      Charsets.UTF_8.newEncoder()
        .onMalformedInput(CodingErrorAction.REPLACE)
        .onUnmappableCharacter(CodingErrorAction.REPLACE)
    val byteBuffer = encoder.encode(charBuffer)
    val exactBytes = ByteArray(byteBuffer.remaining())
    byteBuffer.get(exactBytes)
    if (byteBuffer.hasArray()) {
      Arrays.fill(byteBuffer.array(), 0.toByte())
    }
    return exactBytes
  }
}
