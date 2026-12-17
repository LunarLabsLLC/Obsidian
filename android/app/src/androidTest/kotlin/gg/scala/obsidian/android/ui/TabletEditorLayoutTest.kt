package gg.scala.obsidian.android.ui

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Instant
import java.time.ZoneOffset

/**
 * @author Luna
 * @date 2026-12-13
 */
@RunWith(AndroidJUnit4::class)
class TabletEditorLayoutTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun theDraftRemainsVisibleAsTheEditorCrossesTheTabletBreakpoint() {
        val window = mutableStateOf(DpSize(800.dp, 800.dp))
        val state = VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Tablet draft"), draftDirty = true)
        val actions = inertActions()

        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window.value)) {
                ObsidianTheme {
                    ObsidianApp(state, actions, Instant.EPOCH, ZoneOffset.UTC)
                }
            }
        }
        compose.onNodeWithContentDescription("Search").assertIsDisplayed()
        compose.onNodeWithText("Save login").assertIsDisplayed()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()

        compose.runOnIdle { window.value = DpSize(799.dp, 800.dp) }
        compose.onNodeWithContentDescription("Search").assertDoesNotExist()
        compose.onNodeWithText("Save").assertIsDisplayed()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()

        compose.runOnIdle { window.value = DpSize(1280.dp, 420.dp) }
        compose.onNodeWithContentDescription("Search").assertIsDisplayed()
        compose.onNodeWithText("Save login").assertIsDisplayed()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()
    }
}
