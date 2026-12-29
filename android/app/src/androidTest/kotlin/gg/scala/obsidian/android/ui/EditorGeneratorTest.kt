package gg.scala.obsidian.android.ui

import android.app.UiAutomation
import android.content.res.Configuration
import android.os.Bundle
import android.os.Parcel
import android.view.Surface
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.ui.theme.Appearance
import gg.scala.obsidian.android.ui.theme.appearance
import gg.scala.obsidian.android.vault.VaultSession
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * @author Luna
 * @date 2026-12-22
 */
@RunWith(AndroidJUnit4::class)
class EditorGeneratorTest {
    @get:Rule
    val compose = obsidianComposeRule()

    private val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
    private val generated = SemanticsMatcher("shows a generated password") { node ->
        node.config.getOrNull(SemanticsProperties.Text)?.singleOrNull()?.text.orEmpty().matches(Regex("\\S{20}"))
    }

    @Before
    fun openTheVault() {
        compose.waitUntil(WAIT) { shown("Create a vault") || compose.unlockShown() }
        if (compose.unlockShown()) return unlock()
        compose.onNodeWithText("Create a vault").performClick()
        await("Create your vault")
        compose.onAllNodes(hasSetTextAction())[0].performTextInput(PASSWORD)
        compose.onAllNodes(hasSetTextAction())[1].performTextInput(PASSWORD)
        compose.pressCreateVault()
        await("I saved it, continue")
        compose.checkSavedRecoveryKey(compose.shownRecoveryKey())
        await("Search all items")
    }

    @After
    fun followTheSystemAgain() {
        context().appearance = Appearance.SYSTEM
        automation.setRotation(UiAutomation.ROTATION_UNFREEZE)
    }

    @Test
    fun theEditorGetsTheGeneratedPasswordBackAcrossRotationAndBack() {
        compose.onNodeWithContentDescription("New login").performClick()
        await("Save login")
        compose.onNodeWithContentDescription("Title").performTextInput("Generated")
        compose.onNodeWithContentDescription("Password").performTextInput(TYPED)

        openGenerator()
        compose.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
        assertEquals(TYPED, passwordField())

        openGenerator()
        val password = revealGenerated()
        turnTheDevice()
        compose.onNodeWithText(password).assertExists()
        turnTheDevice()

        compose.press("Use password")
        compose.waitForIdle()
        assertEquals(password, passwordField())

        openGenerator()
        assertNotSaved(password, revealGenerated())
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.recreate()
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.onNodeWithText("Use password").assertDoesNotExist()
        unlock()
        compose.onNodeWithText("Use password").assertDoesNotExist()
    }

    @Test
    fun theChosenAppearanceIsAppliedAndKept() {
        for ((choice, night) in listOf(
            Appearance.DARK to Configuration.UI_MODE_NIGHT_YES,
            Appearance.LIGHT to Configuration.UI_MODE_NIGHT_NO,
        )) {
            compose.openFromMenu("Settings")
            await("Appearance")
            compose.onNodeWithText("Appearance").performClick()
            compose.onNodeWithText(choice.label).performClick()
            compose.waitUntil(WAIT) { configuration().uiMode and Configuration.UI_MODE_NIGHT_MASK == night }
            assertEquals(choice, context().appearance)
            compose.waitUntil(WAIT) { shown(choice.label) }
            compose.onNodeWithText(choice.label).assertIsSelected()
            compose.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
            await("Lock vault")
            compose.activityRule.scenario.recreate()
            compose.waitUntil(WAIT) { compose.unlockShown() }
            assertEquals(night, configuration().uiMode and Configuration.UI_MODE_NIGHT_MASK)
            unlock()
        }
    }

    private fun openGenerator() {
        compose.onNodeWithContentDescription("Generate password").performScrollTo().performClick()
        compose.waitUntil(WAIT) {
            compose.onAllNodesWithContentDescription("Password generated, hidden").fetchSemanticsNodes().isNotEmpty()
        }
    }

    private fun revealGenerated(): String {
        compose.onNodeWithContentDescription("Show password").performScrollTo().performClick()
        compose.waitUntil(WAIT) { compose.onAllNodes(generated).fetchSemanticsNodes().isNotEmpty() }
        return compose.onNode(generated).fetchSemanticsNode().config[SemanticsProperties.Text].single().text
    }

    private fun passwordField(): String {
        compose.onNodeWithContentDescription("Show password").performSemanticsAction(SemanticsActions.OnClick)
        val value = compose.onNodeWithContentDescription("Password").fetchSemanticsNode()
            .config[SemanticsProperties.EditableText].text
        compose.onNodeWithContentDescription("Hide password").performSemanticsAction(SemanticsActions.OnClick)
        return value
    }

    private fun turnTheDevice() {
        val before = configuration().orientation
        compose.activityRule.scenario.onActivity {
            val upright = it.display.rotation == Surface.ROTATION_0
            automation.setRotation(if (upright) UiAutomation.ROTATION_FREEZE_90 else UiAutomation.ROTATION_FREEZE_0)
        }
        compose.waitUntil(WAIT) { configuration().orientation != before }
        compose.waitForIdle()
    }

    private fun assertNotSaved(vararg secrets: String) = compose.activityRule.scenario.onActivity { activity ->
        val state = Bundle()
        InstrumentationRegistry.getInstrumentation().callActivityOnSaveInstanceState(activity, state)
        val parcel = Parcel.obtain()
        val bytes = parcel.run {
            writeBundle(state)
            marshall().also { recycle() }
        }
        for (secret in secrets) for (charset in listOf(Charsets.UTF_8, Charsets.UTF_16LE)) {
            assertFalse(String(bytes, Charsets.ISO_8859_1).contains(String(secret.toByteArray(charset), Charsets.ISO_8859_1)))
        }
    }

    private fun configuration(): Configuration {
        lateinit var current: Configuration
        compose.activityRule.scenario.onActivity { current = Configuration(it.resources.configuration) }
        return current
    }

    private fun unlock() {
        compose.onNode(hasSetTextAction()).performTextInput(PASSWORD)
        compose.press("Unlock")
        await("Search all items")
    }

    private fun await(text: String) = compose.waitUntil(WAIT) { shown(text) }

    private fun shown(text: String) =
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    companion object {
        private const val PASSWORD = "correct horse battery staple"
        private const val TYPED = "typed-by-hand-1234"
        private const val WAIT = 60_000L

        private fun context() = ApplicationProvider.getApplicationContext<android.content.Context>()

        @BeforeClass
        @JvmStatic
        fun startWithoutAVault() {
            val files = context().filesDir
            files.listFiles { file -> file.name.startsWith(VaultSession.VAULT_FILE) }
                ?.forEach(File::delete)
        }
    }
}
