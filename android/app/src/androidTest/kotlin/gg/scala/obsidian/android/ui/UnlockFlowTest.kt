package gg.scala.obsidian.android.ui

import android.app.Activity
import android.app.Application
import android.os.Bundle
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.KeyPrompt
import gg.scala.obsidian.android.ObsidianActivity
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.android.vault.ScreenLock
import gg.scala.obsidian.android.vault.VaultSession
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class UnlockFlowTest {
    private val screenLock = ScreenLock()
    private val compose = createEmptyComposeRule()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(screenLock).around(compose)

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val directory = File(app.filesDir, "unlock-flow")
    private var recoveryKey = ""
    private val withTestSession = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityPreCreated(activity: Activity, state: Bundle?) {
            if (activity is ObsidianActivity) {
                ViewModelProvider(activity, models)[VaultViewModel::class.java]
            }
        }

        override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }
    private val models = object : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = VaultViewModel(
            session = VaultSession(
                File(directory, "vault.sqlite").path,
                ALIAS,
                accepts = { true },
                authorize = KeyPrompt,
            ),
            biometricsReady = { screenLock.isSet() },
            copyToClipboard = { _, _ -> },
        ) as T
    }

    @Before
    fun startWithoutAVault() {
        directory.deleteRecursively()
        directory.mkdirs()
        app.registerActivityLifecycleCallbacks(withTestSession)
    }

    @After
    fun dropVault() {
        app.unregisterActivityLifecycleCallbacks(withTestSession)
        directory.deleteRecursively()
    }

    @Test
    fun settingsTurnItOnAndTheScreenLockThenOpensTheVault() = fromTheTurnOnStep {
        compose.onNodeWithText("Turn on").performClick()
        confirmUntil("Device unlock is on")
        compose.onNode(isToggleable()).assertIsOn()

        await("All items")
        compose.onNodeWithText("All items").performClick()
        await("Search all items")
        compose.onNodeWithContentDescription("Lock").performClick()
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.onNodeWithText("Unlock with screen lock").performClick()
        confirmUntil("Search all items")

        compose.onNodeWithContentDescription("Settings").performClick()
        await("Unlock with screen lock")
        compose.onNode(isToggleable()).assertIsOn().performClick()
        await("Turn off device unlock")
        compose.onNode(hasSetTextAction()).performTextInput(PASSWORD)
        compose.onNodeWithText("Turn off").performClick()
        await("Device unlock is off")
        compose.onNode(isToggleable()).assertIsOff()
        await("All items")
        compose.onNodeWithText("All items").performClick()
        await("Search all items")
        compose.onNodeWithContentDescription("Lock").performClick()
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.onNodeWithText("Unlock with screen lock").assertDoesNotExist()
    }

    @Test
    fun aRecoveryKeyOpensTheVaultAndSetsANewPasswordThatKeepsDeviceUnlock() = fromTheTurnOnStep {
        compose.onNodeWithText("Turn on").performClick()
        confirmUntil("Device unlock is on")
        await("All items")
        compose.onNodeWithText("All items").performClick()
        await("Search all items")
        compose.onNodeWithContentDescription("Lock").performClick()
        compose.waitUntil(WAIT) { compose.unlockShown() }

        compose.onNodeWithText("Use Recovery Key").performScrollTo().performClick()
        await("Unlock with your Recovery Key")
        compose.onNodeWithText("Use master password").performScrollTo().performClick()
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.onNode(hasSetTextAction()).assertIsFocused()
        compose.onNodeWithText("Use Recovery Key").performScrollTo().performClick()
        await("Unlock with your Recovery Key")
        compose.onNode(hasSetTextAction()).performTextInput("\n  ${recoveryKey.lowercase()}  ")
        compose.onNodeWithText("56 / 56").assertExists()
        compose.onNodeWithText("Unlock").performScrollTo().performClick()
        await("Set a new master password")
        compose.onAllNodes(hasSetTextAction())[0].performTextInput(NEW_PASSWORD)
        compose.onAllNodes(hasSetTextAction())[1].performTextInput(NEW_PASSWORD)
        compose.onNodeWithText("Set master password").performScrollTo().performClick()
        confirmUntil("Master password changed")

        compose.onNodeWithContentDescription("Lock").performClick()
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.onNodeWithText("Unlock with screen lock").assertExists()
        compose.onNode(hasSetTextAction()).performTextInput(NEW_PASSWORD)
        compose.onNodeWithText("Unlock").performClick()
        await("Search all items")
    }

    @Test
    fun aRemovedScreenLockIsReportedUntilTheNoticeIsDismissed() = fromTheTurnOnStep {
        val lost = "Device unlock was turned off because this device's screen lock was removed. " +
            "You can turn it on again in Settings."
        compose.onNodeWithText("Turn on").performClick()
        confirmUntil("Device unlock is on")
        await("All items")
        compose.onNodeWithText("All items").performClick()
        await("Search all items")
        compose.onNodeWithText(lost).assertDoesNotExist()
        screenLock.remove()
        compose.onNodeWithContentDescription("Lock").performClick()
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.onNodeWithText(lost).assertExists()
        compose.onNodeWithText("Unlock with screen lock").assertDoesNotExist()

        compose.onNode(hasSetTextAction()).performTextInput(PASSWORD)
        compose.onNodeWithText(lost).assertExists()
        compose.onNodeWithText("Unlock").performScrollTo().performClick()
        await("Search all items")
        compose.onNodeWithText(lost).assertIsDisplayed()
        compose.onNodeWithContentDescription("Lock").performClick()
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.onNodeWithText(lost).assertExists()
        compose.onNodeWithContentDescription("Dismiss").performScrollTo().performClick()
        compose.onNodeWithText(lost).assertDoesNotExist()
        compose.onNode(hasSetTextAction()).performTextInput(PASSWORD)
        compose.onNodeWithText("Unlock").performScrollTo().performClick()
        await("Search all items")
        compose.onNodeWithText(lost).assertDoesNotExist()
    }

    @Test
    fun leavingWhileAndroidAsksLocksTheVaultAndTurnsNothingOn() = fromTheTurnOnStep { scenario ->
        compose.onNodeWithText("Turn on").performClick()
        screenLock.awaitPrompt()
        scenario.moveToState(Lifecycle.State.CREATED)
        scenario.moveToState(Lifecycle.State.RESUMED)
        compose.waitUntil(WAIT) { compose.unlockShown() }
        compose.onNodeWithText("Unlock with screen lock").assertDoesNotExist()
    }

    private fun fromTheTurnOnStep(step: (ActivityScenario<ObsidianActivity>) -> Unit) =
        ActivityScenario.launch<ObsidianActivity>(obsidianActivityIntent()).use { scenario ->
            await("Create a vault")
            compose.onNodeWithText("Create a vault").performClick()
            await("Create your vault")
            compose.onNode(isToggleable()).assertIsOff()
            compose.onAllNodes(hasSetTextAction())[0].performTextInput(PASSWORD)
            compose.onAllNodes(hasSetTextAction())[1].performTextInput(PASSWORD)
            compose.pressCreateVault()
            await("I saved it, continue")
            recoveryKey = compose.shownRecoveryKey()
            compose.checkSavedRecoveryKey(recoveryKey)
            await("Search all items")
            compose.onNodeWithContentDescription("Settings").performClick()
            await("Unlock with screen lock")
            compose.onNode(isToggleable()).assertIsOff().performClick()
            await("Turn on device unlock")
            compose.onNode(hasSetTextAction()).performTextInput(PASSWORD)
            step(scenario)
        }

    private fun await(text: String) = compose.waitUntil(WAIT) { shown(text) }

    private fun confirmUntil(text: String) = screenLock.answerPromptsUntil({ shown(text) })

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    private companion object {
        const val ALIAS = "gg.scala.obsidian.test.unlock-flow"
        const val PASSWORD = "correct horse battery staple"
        const val NEW_PASSWORD = "another long master password"
        const val WAIT = 60_000L
    }
}
