package com.keyguard.security

data class LockoutAssessment(
  val failedAttempts: Int,
  val lockoutUntilEpochMillis: Long,
  val lockoutUntilElapsedMillis: Long = 0L,
  val lockoutBootCount: Int = 0,
  val cooldownSeconds: Int,
)

/**
 * Progressive exponential rate-limiting policy for Master Password unlock attempts.
 * First 2 wrong attempts allow immediate retry; starting on the 3rd consecutive failure,
 * enforces progressive cooldowns: 5s -> 15s -> 30s -> 60s (capped at 60s).
 *
 * Anchors cooldowns to monotonic elapsedRealtime (scoped by bootCount) when available
 * so manual forward changes to the device wall clock cannot bypass active lockouts.
 */
object UnlockRateLimiter {
  const val FREE_ATTEMPTS_BEFORE_LOCKOUT = 2
  const val MAX_COOLDOWN_MILLIS = 60_000L

  private val BACKOFF_SECONDS = intArrayOf(5, 15, 30, 60)

  fun computeCooldownMillis(failedAttempts: Int): Long {
    if (failedAttempts <= FREE_ATTEMPTS_BEFORE_LOCKOUT) return 0L
    val penaltyIndex =
      (failedAttempts - FREE_ATTEMPTS_BEFORE_LOCKOUT - 1).coerceIn(0, BACKOFF_SECONDS.lastIndex)
    return BACKOFF_SECONDS[penaltyIndex] * 1_000L
  }

  fun remainingCooldownMillis(
    lockoutUntilEpochMillis: Long,
    nowEpochMillis: Long,
    lockoutUntilElapsedMillis: Long = 0L,
    nowElapsedMillis: Long = 0L,
    lockoutBootCount: Int = 0,
    currentBootCount: Int = 0,
  ): Long {
    if (
      currentBootCount > 0 &&
        lockoutBootCount == currentBootCount &&
        lockoutUntilElapsedMillis > 0L &&
        nowElapsedMillis > 0L
    ) {
      if (nowElapsedMillis >= lockoutUntilElapsedMillis) return 0L
      return (lockoutUntilElapsedMillis - nowElapsedMillis).coerceIn(0L, MAX_COOLDOWN_MILLIS)
    }

    if (lockoutUntilEpochMillis <= 0L || nowEpochMillis >= lockoutUntilEpochMillis) {
      return 0L
    }
    // Cap remaining wait at MAX_COOLDOWN_MILLIS to avoid permanent lockouts if device clock jumps backward.
    return (lockoutUntilEpochMillis - nowEpochMillis).coerceIn(0L, MAX_COOLDOWN_MILLIS)
  }

  fun remainingCooldownSeconds(
    lockoutUntilEpochMillis: Long,
    nowEpochMillis: Long,
    lockoutUntilElapsedMillis: Long = 0L,
    nowElapsedMillis: Long = 0L,
    lockoutBootCount: Int = 0,
    currentBootCount: Int = 0,
  ): Int {
    val remainingMs =
      remainingCooldownMillis(
        lockoutUntilEpochMillis = lockoutUntilEpochMillis,
        nowEpochMillis = nowEpochMillis,
        lockoutUntilElapsedMillis = lockoutUntilElapsedMillis,
        nowElapsedMillis = nowElapsedMillis,
        lockoutBootCount = lockoutBootCount,
        currentBootCount = currentBootCount,
      )
    if (remainingMs <= 0L) return 0
    return ((remainingMs + 999L) / 1_000L).toInt()
  }

  fun recordFailure(
    currentFailedAttempts: Int,
    nowEpochMillis: Long,
    nowElapsedMillis: Long = 0L,
    currentBootCount: Int = 0,
    tamperedState: Boolean = false,
  ): LockoutAssessment {
    val baseAttempts =
      if (tamperedState) {
        currentFailedAttempts.coerceAtLeast(FREE_ATTEMPTS_BEFORE_LOCKOUT)
      } else {
        currentFailedAttempts.coerceAtLeast(0)
      }
    val nextAttempts = baseAttempts + 1
    val cooldownMs = computeCooldownMillis(nextAttempts)
    val lockoutUntilEpoch = if (cooldownMs > 0L) nowEpochMillis + cooldownMs else 0L
    val lockoutUntilElapsed =
      if (cooldownMs > 0L && nowElapsedMillis > 0L) nowElapsedMillis + cooldownMs else 0L
    return LockoutAssessment(
      failedAttempts = nextAttempts,
      lockoutUntilEpochMillis = lockoutUntilEpoch,
      lockoutUntilElapsedMillis = lockoutUntilElapsed,
      lockoutBootCount = if (cooldownMs > 0L) currentBootCount else 0,
      cooldownSeconds = (cooldownMs / 1_000L).toInt(),
    )
  }
}
