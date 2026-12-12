package com.visepass.security

import java.security.SecureRandom
import kotlin.math.log2

data class PasswordOptions(
  val length: Int = 20,
  val includeUppercase: Boolean = true,
  val includeLowercase: Boolean = true,
  val includeDigits: Boolean = true,
  val includeSymbols: Boolean = true,
  val excludeAmbiguous: Boolean = true,
) {
  val hasAnyCharacterClass: Boolean
    get() = includeUppercase || includeLowercase || includeDigits || includeSymbols
}

enum class PasswordStrengthLevel(val label: String) {
  WEAK("Weak"),
  FAIR("Fair"),
  STRONG("Strong"),
  EXCELLENT("Excellent"),
}

data class PasswordStrength(
  val level: PasswordStrengthLevel,
  val entropyBits: Double,
  val progress: Float,
)

object PasswordGenerator {
  private const val UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
  private const val LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
  private const val DIGITS = "0123456789"
  private const val SYMBOLS = "!@#\$%^&*()-_=+[]{}|;:,.<>?/~"
  private val AMBIGUOUS_CHARS = setOf('0', 'O', 'o', '1', 'l', 'I')

  private val secureRandom = SecureRandom()

  fun generateChars(options: PasswordOptions): CharArray {
    val safeLength = options.length.coerceIn(8, 64)
    val pools = buildPools(options)
    if (pools.isEmpty()) {
      return generateChars(options.copy(includeLowercase = true, includeDigits = true))
    }

    val combinedPool = pools.joinToString(separator = "")
    val result = CharArray(safeLength)

    // Guarantee at least one character from every selected pool.
    var index = 0
    for (pool in pools) {
      if (index < safeLength) {
        result[index++] = pool[secureRandom.nextInt(pool.length)]
      }
    }

    while (index < safeLength) {
      result[index++] = combinedPool[secureRandom.nextInt(combinedPool.length)]
    }

    // Cryptographically unbiased Fisher-Yates shuffle.
    for (i in result.lastIndex downTo 1) {
      val j = secureRandom.nextInt(i + 1)
      val tmp = result[i]
      result[i] = result[j]
      result[j] = tmp
    }

    return result
  }

  fun generate(options: PasswordOptions): String {
    val chars = generateChars(options)
    return try {
      String(chars)
    } finally {
      AesGcmCipher.wipe(chars)
    }
  }

  fun estimateStrength(password: CharArray): PasswordStrength {
    if (password.isEmpty()) {
      return PasswordStrength(PasswordStrengthLevel.WEAK, 0.0, 0f)
    }
    var hasLower = false
    var hasUpper = false
    var hasDigit = false
    var hasSymbol = false

    for (c in password) {
      when {
        c.isLowerCase() -> hasLower = true
        c.isUpperCase() -> hasUpper = true
        c.isDigit() -> hasDigit = true
        else -> hasSymbol = true
      }
    }

    var poolSize = 0
    if (hasLower) poolSize += 26
    if (hasUpper) poolSize += 26
    if (hasDigit) poolSize += 10
    if (hasSymbol) poolSize += 28
    if (poolSize == 0) poolSize = 26

    val entropy = password.size * log2(poolSize.toDouble())
    val level =
      when {
        entropy < 40.0 -> PasswordStrengthLevel.WEAK
        entropy < 64.0 -> PasswordStrengthLevel.FAIR
        entropy < 90.0 -> PasswordStrengthLevel.STRONG
        else -> PasswordStrengthLevel.EXCELLENT
      }
    val progress = (entropy / 112.0).toFloat().coerceIn(0.05f, 1f)
    return PasswordStrength(level = level, entropyBits = entropy, progress = progress)
  }

  private fun buildPools(options: PasswordOptions): List<String> {
    val pools = mutableListOf<String>()
    fun filterPool(raw: String): String =
      if (options.excludeAmbiguous) raw.filterNot { it in AMBIGUOUS_CHARS } else raw

    if (options.includeUppercase) {
      filterPool(UPPERCASE).takeIf { it.isNotEmpty() }?.let(pools::add)
    }
    if (options.includeLowercase) {
      filterPool(LOWERCASE).takeIf { it.isNotEmpty() }?.let(pools::add)
    }
    if (options.includeDigits) {
      filterPool(DIGITS).takeIf { it.isNotEmpty() }?.let(pools::add)
    }
    if (options.includeSymbols) {
      filterPool(SYMBOLS).takeIf { it.isNotEmpty() }?.let(pools::add)
    }
    return pools
  }
}
