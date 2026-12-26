package gg.scala.obsidian.android.ui

import android.content.res.Configuration
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.ime
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.WindowInsets
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.requestFocus
import androidx.compose.ui.test.then
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.core.graphics.Insets
import androidx.core.view.WindowInsetsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import kotlinx.coroutines.awaitCancellation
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

    private fun show(state: VaultUiState) = compose.setContent {
        val insets = WindowInsetsCompat.Builder().setInsets(
            WindowInsetsCompat.Type.ime(),
            Insets.of(0, 0, 0, if (keyboard) with(compose.density) { KEYBOARD.roundToPx() } else 0),
        ).build()
        DeviceConfigurationOverride(
            DeviceConfigurationOverride.ForcedSize(WINDOW) then DeviceConfigurationOverride.WindowInsets(insets),
        ) {
            val landscape = Configuration(LocalConfiguration.current).apply {
                screenHeightDp = WINDOW.height.value.toInt()
            }
            CompositionLocalProvider(LocalConfiguration provides landscape) {
                InterceptPlatformTextInput({ _, _ -> awaitCancellation() }) {
                    ObsidianTheme {
                        ObsidianApp(state, inertActions(), ZoneOffset.UTC, insets = WindowInsets.ime)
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
