package com.visepass.autofill

import android.os.SystemClock
import com.visepass.security.AesGcmCipher
import com.visepass.security.SecretChars
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class PendingSaveMetadata(
  val token: String,
  val title: String,
  val target: String,
  val username: String,
)

class PendingSavePayload(
  val title: String,
  val target: String,
  val username: String,
  val passwordSecret: SecretChars,
  val createdElapsedMs: Long,
) : AutoCloseable {
  override fun close() {
    passwordSecret.wipe()
  }
}

/**
 * Process-local ephemeral cache holding Autofill onSaveRequest credentials behind an
 * opaque UUID token so plaintext passwords are never serialized into Intent extras or
 * mutable PendingIntents. Entries expire automatically and are wiped via Arrays.fill
 * immediately upon consumption, cancellation, or expiration.
 */
object PendingAutofillSaveStore {
  private const val ENTRY_TTL_MS = 120_000L
  private val entries = ConcurrentHashMap<String, PendingSavePayload>()

  fun put(
    title: String,
    target: String,
    username: String,
    passwordChars: CharArray,
    nowElapsedMs: Long = elapsedMs(),
  ): String {
    purgeExpired(nowElapsedMs)
    val token = UUID.randomUUID().toString()
    val payload =
      try {
        PendingSavePayload(
          title = title,
          target = target,
          username = username,
          passwordSecret = SecretChars.wrap(passwordChars),
          createdElapsedMs = nowElapsedMs,
        )
      } finally {
        AesGcmCipher.wipe(passwordChars)
      }
    entries[token] = payload
    return token
  }

  fun peekMetadata(
    token: String?,
    nowElapsedMs: Long = elapsedMs(),
  ): PendingSaveMetadata? {
    purgeExpired(nowElapsedMs)
    val key = token?.takeIf { it.isNotBlank() } ?: return null
    val payload = entries[key] ?: return null
    return PendingSaveMetadata(
      token = key,
      title = payload.title,
      target = payload.target,
      username = payload.username,
    )
  }

  fun consume(
    token: String?,
    nowElapsedMs: Long = elapsedMs(),
  ): PendingSavePayload? {
    purgeExpired(nowElapsedMs)
    val key = token?.takeIf { it.isNotBlank() } ?: return null
    return entries.remove(key)
  }

  fun discard(token: String?) {
    val key = token?.takeIf { it.isNotBlank() } ?: return
    entries.remove(key)?.close()
  }

  fun clearAll() {
    val iterator = entries.entries.iterator()
    while (iterator.hasNext()) {
      val entry = iterator.next()
      entry.value.close()
      iterator.remove()
    }
  }

  private fun purgeExpired(nowElapsedMs: Long) {
    val iterator = entries.entries.iterator()
    while (iterator.hasNext()) {
      val entry = iterator.next()
      if (nowElapsedMs - entry.value.createdElapsedMs > ENTRY_TTL_MS) {
        entry.value.close()
        iterator.remove()
      }
    }
  }

  private fun elapsedMs(): Long =
    runCatching { SystemClock.elapsedRealtime() }.getOrElse { System.currentTimeMillis() }
}
