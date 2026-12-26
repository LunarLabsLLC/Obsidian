package gg.scala.obsidian.android.ui

import androidx.compose.ui.test.onAllNodesWithText
import androidx.lifecycle.Lifecycle
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AutoLockTest {
    @get:Rule
    val compose = obsidianComposeRule()

    @Test
    fun leavingTheForegroundLocksTheVaultThatWasOpen() {
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.unlockWith(PASSWORD)
        compose.waitUntil(WAIT) { shown("Search all items") }

        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)

        compose.waitUntil(WAIT) { compose.unlockShown() }
    }

    private fun shown(text: String) =
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    companion object {
        private const val PASSWORD = "correct horse battery staple"
        private const val WAIT = 60_000L

        @BeforeClass
        @JvmStatic
        fun startWithAVault() = seedVault(PASSWORD)
    }
}
