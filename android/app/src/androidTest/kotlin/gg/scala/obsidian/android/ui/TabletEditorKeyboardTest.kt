package gg.scala.obsidian.android.ui

import android.view.WindowInsets
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.click
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * @author Luna
 * @date 2026-12-13
 */
@RunWith(AndroidJUnit4::class)
class TabletEditorKeyboardTest {
    @get:Rule
    val compose = obsidianComposeRule()

    @Test
    fun theSaveButtonCanBeTappedWhileTheSoftwareKeyboardIsOpen() {
        val activity = compose.activity
        val width = activity.resources.configuration.screenWidthDp
        assumeTrue("Requires a tablet-width emulator", width >= 800)
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.unlockWith(PASSWORD)
        compose.waitUntil(WAIT) { shown("Search all items") }
        compose.onNodeWithContentDescription("New login").performClick()

        val title = compose.onNodeWithContentDescription("Title")
        title.performScrollTo().performTouchInput { click() }
        title.performTextInput("Keyboard test login")
        compose.waitUntil(WAIT) {
            compose.runOnIdle {
                activity.window.decorView.rootWindowInsets?.isVisible(WindowInsets.Type.ime()) == true
            }
        }
        val note = compose.onNodeWithContentDescription("Notes")
        note.performScrollTo().performTouchInput { click() }
        note.performTextInput("Reachable with the keyboard open")
        note.assertIsDisplayed()
        assertTrue(compose.runOnIdle {
            activity.window.decorView.rootWindowInsets?.isVisible(WindowInsets.Type.ime()) == true
        })
        compose.onNodeWithText("Save login").assertIsDisplayed().performTouchInput { click() }
        compose.waitUntil(WAIT) { shown("Reachable with the keyboard open") }
        compose.onNodeWithText("Save login").assertDoesNotExist()
    }

    private fun shown(text: String) =
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    companion object {
        private const val PASSWORD = "correct horse battery staple"
        private const val WAIT = 30_000L

        @BeforeClass
        @JvmStatic
        fun startWithAVault() = seedVault(PASSWORD)
    }
}
