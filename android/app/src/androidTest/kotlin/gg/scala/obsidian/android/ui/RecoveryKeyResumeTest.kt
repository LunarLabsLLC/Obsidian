package gg.scala.obsidian.android.ui

import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.vault.VaultSession
import org.junit.Assert.assertEquals
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class RecoveryKeyResumeTest {
    @get:Rule
    val compose = obsidianComposeRule()

    @Test
    fun aRecoveryKeyLeftUnsavedIsShownAgainAfterUnlockingAndOnlyUntilItIsSaved() {
        compose.waitUntil(WAIT) { shown("Create a vault") }
        compose.onNodeWithText("Create a vault").performClick()
        compose.waitUntil(WAIT) { shown("Create your vault") }
        compose.onAllNodes(hasSetTextAction())[0].performTextInput(PASSWORD)
        compose.onAllNodes(hasSetTextAction())[1].performTextInput(PASSWORD)
        compose.onNodeWithText("Create vault").performScrollTo().performClick()
        compose.waitUntil(WAIT) { shown("I saved it, continue") }
        val shownOnce = compose.shownRecoveryKey()
        val tail = shownOnce.takeLast(4)
        val wrongTail = if (tail == "0000") "1111" else "0000"
        compose.onNodeWithText("I saved it, continue").performScrollTo().performClick()
        compose.onNodeWithText("Check your Recovery Key").assertExists()
        compose.onNodeWithText("Copy Recovery Key").assertDoesNotExist()
        compose.onNode(isShownRecoveryKey).assertDoesNotExist()

        val input = compose.onNode(hasSetTextAction())
        input.performScrollTo().performTextInput(shownOnce)
        input.assertTextEquals("")
        compose.onNodeWithText("Confirm").assertIsNotEnabled()
        input.performTextInput(wrongTail)
        compose.onNodeWithText("Confirm").performScrollTo().performClick()
        val mismatch = compose.onNodeWithText("That does not match your Recovery Key. Check the last group in the copy you saved.")
        mismatch.assertExists()
        input.performTextReplacement(tail)
        mismatch.assertDoesNotExist()

        compose.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
        compose.onNodeWithText("I saved it, continue").performScrollTo().performClick()
        input.assertTextEquals("")
        input.performTextInput(tail)
        compose.onNodeWithText("Show the key again").performScrollTo().performClick()
        compose.onNodeWithText("I saved it, continue").performScrollTo().performClick()
        input.assertTextEquals("")
        input.performTextInput(tail)

        leaveAndReturn()
        unlock()
        compose.waitUntil(WAIT) { shown("I saved it, continue") }
        assertEquals("a different recovery key came back", shownOnce, compose.shownRecoveryKey())

        compose.checkSavedRecoveryKey(shownOnce)
        compose.waitUntil(WAIT) { shown("Search") }

        leaveAndReturn()
        unlock()
        compose.waitUntil(WAIT) { shown("Search") }
    }

    private fun leaveAndReturn() {
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        compose.waitUntil(WAIT) { compose.unlockShown() }
    }

    private fun unlock() {
        compose.onNode(hasSetTextAction()).performTextInput(PASSWORD)
        compose.onNodeWithText("Unlock").performScrollTo().performClick()
    }

    private fun shown(text: String) =
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    companion object {
        private const val PASSWORD = "correct horse battery staple"
        private const val WAIT = 60_000L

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
