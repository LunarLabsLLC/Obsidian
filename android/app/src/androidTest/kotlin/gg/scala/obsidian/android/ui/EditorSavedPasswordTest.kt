package gg.scala.obsidian.android.ui

import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.autofill.toAutofillValue
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.click
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.pressKey
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.SAVED_PASSWORD
import gg.scala.obsidian.android.ui.screen.EditLoginScreen
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * @author Luna
 * @date 2026-12-26
 */
@RunWith(AndroidJUnit4::class)
class EditorSavedPasswordTest {
    @get:Rule
    val compose = createComposeRule()

    private val draft = mutableStateOf(LoginDraft(itemId = "1", title = "Example Mail", savedPassword = true))
    private val shown = mutableStateOf<String?>(null)
    private val saved get() = compose.onNodeWithContentDescription("Password, saved")
    private val typed get() = compose.onNodeWithContentDescription("Password")

    @Test
    fun aScreenReaderHearsThatAPasswordIsSavedButNotHowLongItIs() {
        show()
        val spoken = spoken("Password, saved")
        assertTrue("the field reads \"${spoken.text}\"", spoken.text.isNullOrEmpty())
        assertTrue(spoken.textSelectionEnd <= 0)
        assertTrue(spoken.isPassword)
        val offered = saved.fetchSemanticsNode().config
        assertEquals("", offered[SemanticsProperties.InputText].text)
        assertEquals("", offered[SemanticsProperties.FillableData].toAutofillValue()?.textValue?.toString())

        compose.runOnIdle { draft.value = LoginDraft(itemId = "1", title = "Example Mail") }
        assertTrue(spoken("Password").text.isNullOrEmpty())
    }

    @Test
    fun typingReplacesTheDots() {
        show()
        saved.performClick().performTextInput("new")
        compose.runOnIdle { assertEquals("new", draft.value.password) }
        typed.performTextInput(" one")
        compose.runOnIdle { assertEquals("new one", draft.value.password) }
    }

    @Test
    fun deletingFromAnywhereInTheDotsRemovesThePassword() {
        show()
        saved.performTouchInput { click(Offset(1f, centerY)) }
        compose.runOnIdle { assertEquals(SAVED_PASSWORD, draft.value.passwordField) }
        saved.performKeyInput { pressKey(Key.Backspace) }
        compose.runOnIdle { assertTrue(draft.value.removesPassword) }
        compose.onNodeWithText("Saving removes the saved password.").assertIsDisplayed()

        typed.performTextInput("new")
        compose.onNodeWithText("Saving removes the saved password.").assertDoesNotExist()
        compose.runOnIdle { assertEquals("new", draft.value.password) }
    }

    @Test
    fun theEyeShowsTheSavedPasswordAndTypingEditsIt() {
        show()
        compose.onNodeWithContentDescription("Show password").performClick()
        assertEquals("horse", spoken("Password").text?.toString())
        val offered = typed.fetchSemanticsNode().config
        assertEquals("", offered[SemanticsProperties.InputText].text)
        assertEquals("", offered[SemanticsProperties.FillableData].toAutofillValue()?.textValue?.toString())
        compose.onNodeWithContentDescription("Hide password").performClick()
        assertTrue(spoken("Password, saved").text.isNullOrEmpty())
        compose.runOnIdle { assertTrue(draft.value.keepPassword) }

        saved.performClick()
        compose.onNodeWithContentDescription("Show password").performClick()
        typed.performKeyInput { pressKey(Key.S) }
        compose.runOnIdle { assertEquals("horses", draft.value.password) }
        assertEquals("horses", spoken("Password").text?.toString())
        compose.onNodeWithContentDescription("Hide password").performClick()
        compose.runOnIdle { assertEquals(false, draft.value.revealPassword) }
    }

    private fun show() = compose.setContent {
        ObsidianTheme {
            EditLoginScreen(
                draft = draft.value,
                titleError = null,
                busy = false,
                onChange = { change -> draft.value = change(draft.value) },
                onCancel = {},
                onSave = {},
                shownPassword = shown.value.takeIf { draft.value.keepPassword },
                onRevealSaved = { shown.value = if (shown.value == null) "horse" else null },
            )
        }
    }

    private fun spoken(name: String): AccessibilityNodeInfo {
        compose.waitForIdle()
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        automation.waitForIdle(500, 10_000)
        automation.clearCache()
        val found = automation.rootInActiveWindow?.find(name)
        assertNotNull("\"$name\" is not in the accessibility tree", found)
        return found!!
    }

    private fun AccessibilityNodeInfo.find(name: String): AccessibilityNodeInfo? =
        (0 until childCount).mapNotNull(::getChild).let { children ->
            takeIf { isEditable && children.any { it.contentDescription == name } }
                ?: children.firstNotNullOfOrNull { it.find(name) }
        }
}
