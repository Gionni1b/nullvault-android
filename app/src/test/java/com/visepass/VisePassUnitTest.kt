package com.visepass

import com.visepass.ui.VaultUiState
import com.visepass.data.VaultEntry
import org.junit.Assert.assertEquals
import org.junit.Test

class VisePassUnitTest {
  @Test
  fun `vault ui state filters by title, domain, and username`() {
    val entries =
      listOf(
        VaultEntry("1", "GitHub", "github.com", "alice@dev.io", "pw1".toCharArray(), "", 1L),
        VaultEntry("2", "Proton", "me.proton.android", "alice@proton.me", "pw2".toCharArray(), "", 2L),
      )
    val state = VaultUiState(entries = entries, searchQuery = "proton.android")
    assertEquals(1, state.filteredEntries.size)
    assertEquals("Proton", state.filteredEntries.single().title)
    entries.forEach { it.wipePassword() }
  }
}
