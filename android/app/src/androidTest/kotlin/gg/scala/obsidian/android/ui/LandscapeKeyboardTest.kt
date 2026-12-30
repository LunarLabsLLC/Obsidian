package gg.scala.obsidian.android.ui

import android.content.res.Configuration
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.ime
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.WindowInsets
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.isDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.requestFocus
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.core.graphics.Insets
import androidx.core.view.WindowInsetsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.NameDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.VaultIcon
import kotlinx.coroutines.awaitCancellation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.ZoneOffset

/**
 * @author Luna
 * @date 2026-12-25
 */
@OptIn(ExperimentalComposeUiApi::class)
@RunWith(AndroidJUnit4::class)
class LandscapeKeyboardTest {
    @get:Rule
    val compose = createComposeRule()

    private var keyboard by mutableStateOf(false)
    private var window by mutableStateOf(WINDOW)
    private var keyboardHeight by mutableStateOf(KEYBOARD)
    private var extraPixels by mutableIntStateOf(0)
    private var note by mutableStateOf("")

    @Test
    fun theUnlockButtonStaysReachableWithAndWithoutTheKeyboard() {
        show(VaultUiState(route = Route.UNLOCK))
        val field = compose.onNodeWithContentDescription("Master password")
        val unlock = compose.onNodeWithText("Unlock")
        field.assertIsDisplayed()
        assertWithin(unlock.assertIsDisplayed().getUnclippedBoundsInRoot().bottom.value, WINDOW.height.value)

        field.requestFocus()
        keyboard = true
        compose.waitForIdle()
        val shown = field.getUnclippedBoundsInRoot()
        val key = unlock.getUnclippedBoundsInRoot()
        assertTrue("$shown $key", shown.top >= 0.dp && key.bottom + 12.dp <= ABOVE_KEYBOARD)
    }

    @Test
    fun theFocusedEditorFieldKeepsItsDistanceFromTheKeyboard() {
        show(VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")))
        keyboard = true
        compose.waitForIdle()
        for (label in listOf("Username", "Website")) {
            val field = compose.onNodeWithContentDescription(label).requestFocus()
            compose.waitForIdle()
            assertWithin(field.getUnclippedBoundsInRoot().bottom.value + 15.5f, ABOVE_KEYBOARD.value)
        }
    }

    @Test
    fun aTapCountsWhileTheEditorScrollsForTheKeyboard() {
        var presses = 0
        show(
            VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")),
            actions = inertActions(changeDraft = { presses++ }),
        )
        compose.onNodeWithContentDescription("Password").requestFocus()
        compose.waitForIdle()
        compose.mainClock.autoAdvance = false
        val eye = compose.onNodeWithContentDescription("Show password")
        val before = eye.getUnclippedBoundsInRoot().top
        keyboard = true
        compose.mainClock.advanceTimeUntil { eye.isDisplayed() && eye.getUnclippedBoundsInRoot().top < before }
        eye.performClick()
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        assertEquals(1, presses)
    }

    @Test
    fun movingToTheNotesWithTheKeyboardOpenShowsThemAndComesToRest() {
        show(VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")))
        keyboard = true
        compose.onNodeWithContentDescription("Website").requestFocus()
        compose.waitForIdle()
        val notes = compose.onNodeWithContentDescription("Notes").requestFocus()
        compose.waitForIdle()
        val shown = notes.assertIsDisplayed().getUnclippedBoundsInRoot()
        assertTrue("$shown", shown.top >= 0.dp && shown.bottom <= ABOVE_KEYBOARD)
    }

    @Test
    fun everyFieldComesToRestWithAnOddNumberOfSparePixels() {
        show(VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")))
        keyboard = true
        keyboardHeight = 236.dp
        for (extra in 0..3) {
            extraPixels = extra
            for (label in listOf("Title", "Password", "Title", "Website")) {
                compose.onNodeWithContentDescription(label).requestFocus()
                compose.waitForIdle()
            }
        }
    }

    @Test
    fun tappingTheNotesWithTheKeyboardClosedLeavesThemAboveIt() {
        show(VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")))
        for ((size, height) in listOf(
            WINDOW to KEYBOARD,
            DpSize(360.dp, 640.dp) to 290.dp,
            DpSize(1280.dp, 800.dp) to 330.dp,
        )) {
            keyboard = false
            window = size
            keyboardHeight = height
            compose.onNodeWithContentDescription("Title").requestFocus()
            compose.waitForIdle()
            val notes = compose.onNodeWithContentDescription("Notes").performScrollTo().performClick()
            compose.waitForIdle()
            keyboard = true
            compose.waitForIdle()
            assertWithin(notes.getUnclippedBoundsInRoot().bottom.value, (size.height - height).value + 0.5f)
        }
    }

    @Test
    fun theNotesStayInViewWithEveryLetter() {
        show(
            VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")),
            actions = inertActions(changeDraft = { change -> note = change(LoginDraft(note = note)).note }),
        )
        keyboard = true
        val notes = compose.onNodeWithContentDescription("Notes").requestFocus()
        for (typed in listOf("a", "ab", "abc")) {
            notes.performTextInput(typed.takeLast(1))
            compose.waitForIdle()
            assertEquals(typed, note)
            assertEquals(typed, notes.getUnclippedBoundsInRoot(), notes.getBoundsInRoot())
        }
    }

    @Test
    fun aSlowTapCountsWhenItStartsWhileTheEditorScrolls() {
        var presses = 0
        show(
            VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")),
            actions = inertActions(changeDraft = { presses++ }),
        )
        compose.onNodeWithContentDescription("Password").requestFocus()
        compose.waitForIdle()
        compose.mainClock.autoAdvance = false
        val eye = compose.onNodeWithContentDescription("Show password")
        val before = eye.getUnclippedBoundsInRoot().top
        keyboard = true
        compose.mainClock.advanceTimeUntil { eye.isDisplayed() && eye.getUnclippedBoundsInRoot().top < before }
        eye.performTouchInput { down(center) }
        compose.mainClock.advanceTimeBy(1_000)
        eye.performTouchInput {
            moveBy(Offset(1f, 0f))
            up()
        }
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        assertEquals(1, presses)
    }

    @Test
    fun aTapThatStopsAFlingPressesNothing() {
        var presses = 0
        show(
            VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Example login")),
            actions = inertActions(changeDraft = { presses++ }),
        )
        keyboard = true
        compose.waitForIdle()
        compose.mainClock.autoAdvance = false
        val eye = compose.onNodeWithContentDescription("Show password")
        compose.onNode(hasScrollAction() and hasAnyDescendant(hasContentDescription("Show password")))
            .performTouchInput { swipeUp(durationMillis = 40) }
        compose.mainClock.advanceTimeByFrame()
        compose.mainClock.advanceTimeUntil { eye.isDisplayed() }
        eye.performClick()
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        assertEquals(0, presses)
    }

    @Test
    fun theVaultNameAndItsErrorStayReachableWithLargeText() {
        val error = "This name is too long. Use a shorter one."
        show(
            VaultUiState(route = Route.NAME, nameDraft = NameDraft("Lab", "homelab", VaultIcon.SERVER, refused = error)),
            fontScale = 2f,
        )
        keyboard = true
        compose.waitForIdle()
        val field = compose.onNodeWithContentDescription("Name").requestFocus()
        compose.waitForIdle()
        for (node in listOf(field, compose.onNodeWithText(error), compose.onNodeWithText("Save"))) {
            val shown = node.performScrollTo().assertIsDisplayed().getUnclippedBoundsInRoot()
            assertTrue("$shown", shown.top >= 0.dp)
            assertWithin(shown.bottom.value, ABOVE_KEYBOARD.value + 0.5f)
        }
    }

    private fun show(
        state: VaultUiState,
        fontScale: Float = 1f,
        actions: VaultActions = inertActions(),
    ) = compose.setContent {
        DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window)) {
            val density = LocalDensity.current
            val insets = WindowInsetsCompat.Builder().setInsets(
                WindowInsetsCompat.Type.ime(),
                Insets.of(0, 0, 0, if (keyboard) with(density) { keyboardHeight.roundToPx() + extraPixels } else 0),
            ).build()
            val landscape = Configuration(LocalConfiguration.current).apply {
                screenWidthDp = window.width.value.toInt()
                screenHeightDp = window.height.value.toInt()
            }
            DeviceConfigurationOverride(DeviceConfigurationOverride.WindowInsets(insets)) {
                CompositionLocalProvider(
                    LocalConfiguration provides landscape,
                    LocalDensity provides Density(density.density, fontScale),
                ) {
                    InterceptPlatformTextInput({ _, _ -> awaitCancellation() }) {
                        ObsidianTheme {
                            ObsidianApp(state.copy(draft = state.draft?.copy(note = note)), actions, ZoneOffset.UTC, insets = WindowInsets.ime)
                        }
                    }
                }
            }
        }
    }

    private fun assertWithin(bottom: Float, limit: Float) =
        assertTrue("$bottom is below $limit", bottom <= limit)

    private companion object {
        val WINDOW = DpSize(840.dp, 380.dp)
        val KEYBOARD = 210.dp
        val ABOVE_KEYBOARD = WINDOW.height - KEYBOARD
    }
}
