package com.example

import android.view.WindowManager
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp", application = KeyGuardApplication::class)
class NullVaultMainActivityUiTest {

  @get:Rule
  val composeRule = createAndroidComposeRule<MainActivity>()

  @Test
  fun `main activity enforces flag secure, filter touches when obscured, and renders nullvault setup`() {
    composeRule.waitForIdle()
    val activity = composeRule.activity
    val flags = activity.window.attributes.flags
    assertTrue((flags and WindowManager.LayoutParams.FLAG_SECURE) != 0)
    assertTrue(activity.window.decorView.filterTouchesWhenObscured)

    composeRule.onNodeWithText("Create Your Vault").assertIsDisplayed()
    composeRule.onNodeWithTag("setup_create_vault_button").assertIsDisplayed()
  }
}
