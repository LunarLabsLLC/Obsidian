package gg.scala.obsidian.android.ui

import android.content.res.Configuration
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.core.view.WindowCompat
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.vault.VaultSession
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class WelcomeTest {
    @get:Rule
    val compose = obsidianComposeRule()

    @Test
    fun welcomeLeadsToCreateAndBackReturnsWithTheStatusBarOverTheFolds() {
        val configuration = compose.activity.resources.configuration
        assumeTrue(configuration.screenWidthDp < WIDE_FROM)
        val dark = configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
        compose.waitUntil(WAIT) { shown("Create a vault") }
        assertEquals(false, lightStatusBar())

        compose.onNodeWithText("Create a vault").performClick()
        compose.waitUntil(WAIT) { shown("Create your vault") }
        assertEquals(!dark, lightStatusBar())

        compose.runOnUiThread { compose.activity.onBackPressedDispatcher.onBackPressed() }
        compose.waitUntil(WAIT) { shown("Create a vault") }
        assertEquals(false, lightStatusBar())

        compose.onNodeWithText("Create a vault").performClick()
        compose.waitUntil(WAIT) { shown("Create your vault") }
        compose.onNodeWithText("Back").performClick()
        compose.waitUntil(WAIT) { shown("Create a vault") }
    }

    private fun lightStatusBar(): Boolean = compose.runOnIdle {
        WindowCompat.getInsetsController(compose.activity.window, compose.activity.window.decorView)
            .isAppearanceLightStatusBars
    }

    private fun shown(text: String) =
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    companion object {
        private const val WAIT = 30_000L
        private const val WIDE_FROM = 600

        @BeforeClass
        @JvmStatic
        fun startWithoutAVault() {
            val files = ApplicationProvider.getApplicationContext<android.content.Context>().filesDir
            File(files, VaultSession.VAULT_FILE).delete()
            files.listFiles { file -> file.name.startsWith(VaultSession.VAULT_FILE) }
                ?.forEach(File::delete)
        }
    }
}
