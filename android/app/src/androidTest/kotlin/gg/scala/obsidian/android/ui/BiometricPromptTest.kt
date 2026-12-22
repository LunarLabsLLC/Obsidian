package gg.scala.obsidian.android.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Instant
import java.time.ZoneId

@RunWith(AndroidJUnit4::class)
class BiometricPromptTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun theUnlockScreenDoesNotAskForTheSystemPromptByItself() {
        var started = 0
        compose.setContent {
            ObsidianTheme {
                ObsidianApp(
                    state = VaultUiState(route = Route.UNLOCK, biometricOffered = true),
                    actions = inertActions(biometricUnlock = { started++ }),
                    now = Instant.EPOCH,
                    zone = ZoneId.of("UTC"),
                )
            }
        }
        compose.onNodeWithText("Unlock with screen lock").assertIsDisplayed()
        compose.waitForIdle()
        assertEquals("the unlock screen asked for the system prompt on its own", 0, started)
    }

    @Test
    fun theUnlockScreenWaitsWhileThePromptIsOpen() {
        var state by mutableStateOf(VaultUiState(route = Route.UNLOCK, biometricOffered = true))
        compose.setContent {
            ObsidianTheme {
                ObsidianApp(
                    state = state,
                    actions = inertActions(biometricUnlock = { state = state.copy(busy = true) }),
                    now = Instant.EPOCH,
                    zone = ZoneId.of("UTC"),
                )
            }
        }
        compose.onNodeWithText("Unlock with screen lock").performClick()
        compose.onNodeWithText("Unlocking").assertIsDisplayed()
        compose.onNodeWithText("Unlock with screen lock").assertIsNotEnabled()

        compose.runOnIdle { state = state.copy(busy = false) }
        compose.onNode(hasSetTextAction()).assertExists()
        compose.onNodeWithText("Unlocking").assertDoesNotExist()
        compose.onNodeWithText("Unlock with screen lock").assertIsEnabled()
    }
}
