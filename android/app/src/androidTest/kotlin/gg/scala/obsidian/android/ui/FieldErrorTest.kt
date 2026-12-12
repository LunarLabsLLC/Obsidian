package gg.scala.obsidian.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.screen.RecoveryUnlockScreen
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class FieldErrorTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun anErrorScrollsIntoViewUnderItsField() {
        var state by mutableStateOf(VaultUiState(route = Route.RECOVERY_UNLOCK))
        compose.setContent {
            ObsidianTheme {
                Box(Modifier.size(width = 360.dp, height = 240.dp)) {
                    RecoveryUnlockScreen(state, {}, {}, {})
                }
            }
        }
        compose.onNodeWithText(HINT, substring = true).assertIsNotDisplayed()

        state = state.copy(error = ERROR, errorField = Field.RECOVERY_KEY)
        compose.onNodeWithText(ERROR).assertIsDisplayed()
        assertWhole()
        val field = compose.onNode(hasSetTextAction()).getUnclippedBoundsInRoot()
        assertTrue(field.bottom <= compose.onNodeWithText(ERROR).getUnclippedBoundsInRoot().top)

        compose.onNodeWithText("Unlock with your Recovery Key").performScrollTo()
        compose.onNodeWithText(ERROR).assertIsNotDisplayed()
        state = state.copy(error = null, errorField = null)
        compose.waitForIdle()
        state = state.copy(error = ERROR, errorField = Field.RECOVERY_KEY)
        compose.onNodeWithText(ERROR).assertIsDisplayed()
        assertWhole()
    }

    private fun assertWhole() {
        val error = compose.onNodeWithText(ERROR).getUnclippedBoundsInRoot()
        assertTrue("$error", error.top >= 0.dp && error.bottom <= 240.dp)
    }

    private companion object {
        const val HINT = "Hyphens are added for you"
        const val ERROR = "This Recovery Key has a mistyped character. Compare each group with " +
            "the copy you saved."
    }
}
