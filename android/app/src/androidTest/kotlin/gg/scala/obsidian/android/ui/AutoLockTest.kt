package gg.scala.obsidian.android.ui

import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.ObsidianActivity
import gg.scala.obsidian.android.vault.VaultSession
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class AutoLockTest {
    @get:Rule
    val compose = createAndroidComposeRule<ObsidianActivity>()

    @Test
    fun leavingTheForegroundLocksTheVaultThatWasOpen() {
        compose.waitUntil(WAIT) { shown("Create your vault") }
        compose.onAllNodes(hasSetTextAction())[0].performTextInput(PASSWORD)
        compose.onAllNodes(hasSetTextAction())[1].performTextInput(PASSWORD)
        compose.onNodeWithText("Create vault").performScrollTo().performClick()
        compose.waitUntil(WAIT) { shown("I saved it") }
        compose.onNodeWithText("I saved it").performScrollTo().performClick()
        compose.waitUntil(WAIT) { shown("Search") }

        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)

        compose.waitUntil(WAIT) { shown("Unlock Obsidian") }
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
