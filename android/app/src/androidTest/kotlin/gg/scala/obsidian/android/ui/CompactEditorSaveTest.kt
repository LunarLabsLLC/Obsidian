package gg.scala.obsidian.android.ui

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.ZoneOffset

/**
 * @author Luna
 * @date 2026-12-13
 */
@RunWith(AndroidJUnit4::class)
class CompactEditorSaveTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun compactSaveHandlesLargeTextAndBecomesDisabledWhileSaving() {
        val window = mutableStateOf(DpSize(800.dp, 800.dp))
        val fontScale = mutableStateOf(1f)
        val state = mutableStateOf(VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")))
        val actions = inertActions(saveDraft = { state.value = state.value.copy(draftSaving = true) })

        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window.value)) {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale.value)) {
                    ObsidianTheme {
                        ObsidianApp(state.value, actions, ZoneOffset.UTC)
                    }
                }
            }
        }

        val save = compose.onNodeWithText("Save login")
        val cancel = compose.onNodeWithText("Cancel")
        val notes = compose.onNodeWithContentDescription("Notes")

        for (size in listOf(DpSize(800.dp, 800.dp), DpSize(799.dp, 800.dp))) {
            compose.runOnIdle { window.value = size }
            save.assertIsDisplayed().assertIsEnabled()
            cancel.assertIsDisplayed().assertHasClickAction()
            assertTrue(save.getUnclippedBoundsInRoot().top > notes.getUnclippedBoundsInRoot().bottom)
        }

        compose.runOnIdle {
            window.value = DpSize(320.dp, 800.dp)
            fontScale.value = 2f
        }
        for (field in listOf("Title", "Username", "Password", "Website", "Notes")) {
            compose.onNodeWithContentDescription(field).performScrollTo().assertIsDisplayed()
                .assertHeightIsAtLeast(48.dp)
        }
        save.assertIsDisplayed().assertIsEnabled()

        compose.runOnIdle { window.value = DpSize(320.dp, 400.dp) }
        save.performScrollTo().assertIsDisplayed().assertIsEnabled()
        cancel.assertIsDisplayed().assertHasClickAction()

        val saveBounds = save.getUnclippedBoundsInRoot()
        save.performClick()
        save.assertDoesNotExist()
        val saving = compose.onNodeWithText("Saving").assertIsDisplayed().assertIsNotEnabled()
        val savingBounds = saving.getUnclippedBoundsInRoot()
        assertEquals(saveBounds.right - saveBounds.left, savingBounds.right - savingBounds.left)
        cancel.assertIsDisplayed().assertHasClickAction()
    }
}
