package com.visepass.autofill

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PendingAutofillSaveStoreTest {

  @After
  fun tearDown() {
    PendingAutofillSaveStore.clearAll()
  }

  @Test
  fun `put wipes input array, peek returns non-secret metadata, and consume is single-use`() {
    val rawPw = "SuperSecret#123".toCharArray()
    val token =
      PendingAutofillSaveStore.put(
        title = "GitHub",
        target = "github.com",
        username = "alice@dev.io",
        passwordChars = rawPw,
        nowElapsedMs = 1_000L,
      )

    // Caller array must be wiped immediately after storing.
    assertTrue(rawPw.all { it == '\u0000' })

    val meta = PendingAutofillSaveStore.peekMetadata(token, nowElapsedMs = 2_000L)
    assertNotNull(meta)
    assertEquals("github.com", meta?.target)
    assertEquals("alice@dev.io", meta?.username)

    val consumed = PendingAutofillSaveStore.consume(token, nowElapsedMs = 3_000L)
    assertNotNull(consumed)
    consumed!!.passwordSecret.useChars { assertEquals("SuperSecret#123", String(it)) }
    consumed.close()

    // Token must no longer exist after first consumption.
    assertNull(PendingAutofillSaveStore.consume(token, nowElapsedMs = 3_001L))
  }

  @Test
  fun `expired pending save tokens are purged and wiped automatically`() {
    val token =
      PendingAutofillSaveStore.put(
        title = "Brave",
        target = "brave.com",
        username = "bob",
        passwordChars = "TempPw!9".toCharArray(),
        nowElapsedMs = 10_000L,
      )

    assertNull(PendingAutofillSaveStore.peekMetadata(token, nowElapsedMs = 200_000L))
    assertNull(PendingAutofillSaveStore.consume(token, nowElapsedMs = 200_000L))
  }
}
