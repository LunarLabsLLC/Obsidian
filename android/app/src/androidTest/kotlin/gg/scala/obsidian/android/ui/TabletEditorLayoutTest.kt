package gg.scala.obsidian.android.ui

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.GeneratorState
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.ItemSummary
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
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
                    ObsidianApp(state, actions, ZoneOffset.UTC)
                }
            }
        }
        compose.onNodeWithContentDescription("Search").assertIsDisplayed()
        compose.onNodeWithText("Save login").assertIsDisplayed()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()
        val pane = SemanticsMatcher.expectValue(SemanticsProperties.IsTraversalGroup, true)
        val list = hasAnyDescendant(hasContentDescription("Search"))
        val editor = hasAnyDescendant(hasText("Save login"))
        compose.onAllNodes(pane and list and !editor).assertCountEquals(1)
        compose.onAllNodes(pane and editor and !list).assertCountEquals(1)

        compose.runOnIdle { window.value = DpSize(799.dp, 800.dp) }
        compose.onNodeWithContentDescription("Search").assertDoesNotExist()
        compose.onNodeWithText("Save login").assertIsDisplayed()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()

        compose.runOnIdle { window.value = DpSize(1280.dp, 420.dp) }
        compose.onNodeWithContentDescription("Search").assertIsDisplayed()
        compose.onNodeWithText("Save login").assertIsDisplayed()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()
    }

    @Test
    fun theListCopiesPasswordsBesideAnOpenDraft() {
        val row = ItemSummary("vault", "1", "login", "Example Mail", "", null, 0UL)
        val draft = LoginDraft(title = "Tablet draft")
        val state = mutableStateOf(
            VaultUiState(route = Route.EDIT, items = listOf(row), draft = draft, draftDirty = true),
        )
        val copies = mutableListOf<ItemSummary>()
        val actions = inertActions(copyPassword = { copies += it })

        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(1280.dp, 800.dp))) {
                ObsidianTheme {
                    ObsidianApp(state.value, actions, ZoneOffset.UTC)
                }
            }
        }
        val copy = compose.onNodeWithContentDescription("Copy password for Example Mail")
        copy.assertIsDisplayed().performClick()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()
        compose.onNodeWithText("Discard").assertDoesNotExist()

        compose.runOnIdle { state.value = state.value.copy(generator = GeneratorState()) }
        compose.onNodeWithText("Use password").assertIsDisplayed()
        copy.assertIsDisplayed().performClick()
        compose.onNodeWithText("Use password").assertIsDisplayed()
        compose.runOnIdle { assertEquals(listOf(row, row), copies) }
    }
}
