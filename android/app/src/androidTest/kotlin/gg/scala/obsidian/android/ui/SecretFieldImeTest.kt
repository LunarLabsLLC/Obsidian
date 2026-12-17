package gg.scala.obsidian.android.ui

import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.PlatformTextInputInterceptor
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.platform.PlatformTextInputSession
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.requestFocus
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Instant
import java.time.ZoneId
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

@OptIn(ExperimentalComposeUiApi::class)
@RunWith(AndroidJUnit4::class)
class SecretFieldImeTest {
    @get:Rule
    val compose = createComposeRule()

    private val inputType = AtomicInteger(UNSEEN)
    private val imeOptions = AtomicInteger(UNSEEN)

    @Test
    fun theMasterPasswordFieldAsksForAPasswordKeyboardThatDoesNotLearn() {
        focusTheFieldOn(Route.UNLOCK)
        assertTrue(
            "the master password field did not ask for a password keyboard",
            inputType.get() and InputType.TYPE_TEXT_VARIATION_PASSWORD != 0,
        )
        assertEquals(
            "the master password field left autocorrect on",
            0,
            inputType.get() and InputType.TYPE_TEXT_FLAG_AUTO_CORRECT,
        )
        assertTrue(
            "the master password field let the keyboard learn what was typed",
            imeOptions.get() and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING != 0,
        )
    }

    @Test
    fun theSearchFieldAlsoAsksTheKeyboardNotToLearn() {
        focusTheFieldOn(Route.LIST)
        assertEquals(
            "the search field asked for a password keyboard",
            0,
            inputType.get() and InputType.TYPE_TEXT_VARIATION_PASSWORD,
        )
        assertTrue(
            "the search field let the keyboard learn what was typed",
            imeOptions.get() and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING != 0,
        )
    }

    private fun focusTheFieldOn(route: Route) {
        compose.setContent {
            InterceptPlatformTextInput(capture()) {
                ObsidianTheme {
                    ObsidianApp(
                        state = VaultUiState(route = route),
                        actions = inertActions(),
                        now = Instant.EPOCH,
                        zone = ZoneId.of("UTC"),
                    )
                }
            }
        }
        compose.onNode(hasSetTextAction()).requestFocus()
        compose.waitUntil(WAIT_MILLIS) { inputType.get() != UNSEEN }
    }

    private fun capture() = object : PlatformTextInputInterceptor {
        override suspend fun interceptStartInputMethod(
            request: PlatformTextInputMethodRequest,
            nextHandler: PlatformTextInputSession,
        ): Nothing = nextHandler.startInputMethod(
            object : PlatformTextInputMethodRequest {
                override fun createInputConnection(outAttributes: EditorInfo): InputConnection {
                    val connection = request.createInputConnection(outAttributes)
                    imeOptions.set(outAttributes.imeOptions)
                    inputType.set(outAttributes.inputType)
                    return connection
                }
            },
        )
    }

    private companion object {
        const val UNSEEN = -1
        const val WAIT_MILLIS = 10_000L
    }
}
