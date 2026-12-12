package com.visepass.security

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityCoreTest {

  @Test
  fun `aes gcm roundtrip, aad binding, and buffer wipe`() {
    val key = AesGcmCipher.generateVaultKey()
    val aad = "entry-uuid-123".toByteArray(Charsets.UTF_8)
    val secret = "super-secret-password".toByteArray(Charsets.UTF_8)

    val encrypted = AesGcmCipher.encrypt(key, secret, aad)
    assertFalse(secret.contentEquals(encrypted.ciphertextWithTag))
    assertEquals(AesGcmCipher.GCM_IV_BYTES, encrypted.iv.size)

    val decrypted = AesGcmCipher.decrypt(key, encrypted, aad)
    assertArrayEquals(secret, decrypted)

    AesGcmCipher.wipe(key, secret, decrypted)
    assertTrue(key.all { it == 0.toByte() })
    assertTrue(secret.all { it == 0.toByte() })
    assertTrue(decrypted.all { it == 0.toByte() })
  }

  @Test
  fun `session key holder zeroes memory on lock`() {
    val holder = SessionKeyHolder()
    val rawKey = AesGcmCipher.generateVaultKey()
    holder.unlock(rawKey)
    assertTrue(holder.hasKey())
    assertTrue(holder.isUnlocked.value)

    holder.lock()
    assertFalse(holder.hasKey())
    assertFalse(holder.isUnlocked.value)
    assertNull(holder.withVaultKey { it.copyOf() })
  }

  @Test
  fun `password generator respects length and excludes ambiguous characters`() {
    val generatedChars =
      PasswordGenerator.generateChars(
        PasswordOptions(
          length = 24,
          includeUppercase = true,
          includeLowercase = true,
          includeDigits = true,
          includeSymbols = true,
          excludeAmbiguous = true,
        ),
      )
    assertEquals(24, generatedChars.size)
    val ambiguous = setOf('0', 'O', 'o', '1', 'l', 'I')
    assertTrue(generatedChars.none { it in ambiguous })
    AesGcmCipher.wipe(generatedChars)
    assertTrue(generatedChars.all { it == '\u0000' })
  }

  @Test
  fun `kdf engine derives deterministic key for matching spec`() = runTest {
    val engine = Argon2idKeyDerivationEngine()
    val pw1 = "correct-horse-battery-staple".toCharArray()
    val derived = engine.deriveNewKey(pw1)

    val pw2 = "correct-horse-battery-staple".toCharArray()
    val reDerived = engine.deriveKey(pw2, derived.spec)

    assertArrayEquals(derived.keyBytes, reDerived)
    AesGcmCipher.wipe(pw1, pw2)
    AesGcmCipher.wipe(derived.keyBytes, reDerived)
  }

  @Test
  fun `secret chars wipes transient copies and rejects post-wipe access`() {
    val raw = "VaultSecret#99".toCharArray()
    val secret = SecretChars.wrap(raw)
    AesGcmCipher.wipe(raw)

    assertEquals(14, secret.length)
    var escapedCopy: CharArray? = null
    secret.useChars { copy ->
      escapedCopy = copy
      assertEquals("VaultSecret#99", String(copy))
    }
    assertTrue(escapedCopy!!.all { it == '\u0000' })

    secret.wipe()
    assertEquals(0, secret.length)
    assertTrue(secret.isEmpty())
    assertThrows(IllegalStateException::class.java) {
      secret.copyChars()
    }
  }

  @Test
  fun `unlock rate limiter applies progressive 5s 15s 30s 60s backoff after 3 failures`() {
    assertEquals(0L, UnlockRateLimiter.computeCooldownMillis(1))
    assertEquals(0L, UnlockRateLimiter.computeCooldownMillis(2))
    assertEquals(5_000L, UnlockRateLimiter.computeCooldownMillis(3))
    assertEquals(15_000L, UnlockRateLimiter.computeCooldownMillis(4))
    assertEquals(30_000L, UnlockRateLimiter.computeCooldownMillis(5))
    assertEquals(60_000L, UnlockRateLimiter.computeCooldownMillis(6))
    assertEquals(60_000L, UnlockRateLimiter.computeCooldownMillis(10))

    val now = 1_000_000L
    val thirdFailure = UnlockRateLimiter.recordFailure(currentFailedAttempts = 2, nowEpochMillis = now)
    assertEquals(3, thirdFailure.failedAttempts)
    assertEquals(5, thirdFailure.cooldownSeconds)
    assertEquals(3, UnlockRateLimiter.remainingCooldownSeconds(thirdFailure.lockoutUntilEpochMillis, now + 2_000L))
    assertEquals(0, UnlockRateLimiter.remainingCooldownSeconds(thirdFailure.lockoutUntilEpochMillis, now + 5_000L))

    // Backward clock jump guard clamps wait to max 60s.
    assertEquals(60, UnlockRateLimiter.remainingCooldownSeconds(now + 10_000L, now - 5_000_000L))
  }

  @Test
  fun `hmac header integrity signer verifies authentic data and detects tampering`() {
    val signer = HmacHeaderIntegritySigner("test-hmac-key-32-bytes-minimum!!".toByteArray())
    val canonical = "v1|true|ARGON2ID|salt|65536|3|1|iv|key|false|||0|30|true|0|0".toByteArray()
    val mac = signer.sign(canonical)

    assertTrue(signer.verify(canonical, mac))

    val tamperedAutoLock = "v1|true|ARGON2ID|salt|65536|3|1|iv|key|false|||999|30|true|0|0".toByteArray()
    assertFalse(signer.verify(tamperedAutoLock, mac))
    assertFalse(signer.verify(canonical, ByteArray(0)))
  }

  @Test
  fun `rate limiter anchors lockout to monotonic elapsed clock within same boot and falls back after reboot`() {
    val assessment =
      UnlockRateLimiter.recordFailure(
        currentFailedAttempts = 2,
        nowEpochMillis = 1_000_000L,
        nowElapsedMillis = 50_000L,
        currentBootCount = 7,
      )
    assertEquals(3, assessment.failedAttempts)
    assertEquals(55_000L, assessment.lockoutUntilElapsedMillis)
    assertEquals(7, assessment.lockoutBootCount)

    // Wall clock jumped +1 hour ahead manually, but monotonic elapsed time barely moved -> lockout remains active!
    val afterWallClockForwardJump =
      UnlockRateLimiter.remainingCooldownSeconds(
        lockoutUntilEpochMillis = assessment.lockoutUntilEpochMillis,
        nowEpochMillis = 1_000_000L + 3_600_000L,
        lockoutUntilElapsedMillis = assessment.lockoutUntilElapsedMillis,
        nowElapsedMillis = 52_000L,
        lockoutBootCount = assessment.lockoutBootCount,
        currentBootCount = 7,
      )
    assertEquals(3, afterWallClockForwardJump)

    // After monotonic clock elapses 5s, cooldown expires.
    val afterMonotonicExpiry =
      UnlockRateLimiter.remainingCooldownSeconds(
        lockoutUntilEpochMillis = assessment.lockoutUntilEpochMillis,
        nowEpochMillis = 1_000_000L + 3_600_000L,
        lockoutUntilElapsedMillis = assessment.lockoutUntilElapsedMillis,
        nowElapsedMillis = 55_000L,
        lockoutBootCount = assessment.lockoutBootCount,
        currentBootCount = 7,
      )
    assertEquals(0, afterMonotonicExpiry)

    // Across reboot (bootCount increments to 8), wall-clock deadline governs cooldown.
    val acrossRebootStillActive =
      UnlockRateLimiter.remainingCooldownSeconds(
        lockoutUntilEpochMillis = assessment.lockoutUntilEpochMillis,
        nowEpochMillis = 1_002_000L,
        lockoutUntilElapsedMillis = assessment.lockoutUntilElapsedMillis,
        nowElapsedMillis = 1_000L,
        lockoutBootCount = assessment.lockoutBootCount,
        currentBootCount = 8,
      )
    assertEquals(3, acrossRebootStillActive)
  }

  @Test
  fun `rate limiter penalizes tampered header immediately on failure`() {
    val assessment =
      UnlockRateLimiter.recordFailure(
        currentFailedAttempts = 0,
        nowEpochMillis = 2_000_000L,
        nowElapsedMillis = 10_000L,
        currentBootCount = 3,
        tamperedState = true,
      )
    assertEquals(3, assessment.failedAttempts)
    assertEquals(5, assessment.cooldownSeconds)
  }

  @Test
  fun `kdf engine falls back to pbkdf2 on linkage error but throws instead of downgrading on oom`() =
    runTest {
      val linkageFallbackEngine =
        Argon2idKeyDerivationEngine { _, _, _, _, _ ->
          throw UnsatisfiedLinkError("libargon2 not found")
        }
      val pbkdf2Result = linkageFallbackEngine.deriveNewKey("StrongPass#123".toCharArray())
      assertEquals(KdfAlgorithm.PBKDF2_HMAC_SHA256, pbkdf2Result.spec.algorithm)
      AesGcmCipher.wipe(pbkdf2Result.keyBytes)

      val oomEngine =
        Argon2idKeyDerivationEngine { _, _, _, _, _ ->
          throw OutOfMemoryError("64 MiB native allocation failed")
        }
      var threwIllegalState = false
      try {
        oomEngine.deriveNewKey("StrongPass#123".toCharArray())
      } catch (_: IllegalStateException) {
        threwIllegalState = true
      }
      assertTrue(threwIllegalState)
    }
}
