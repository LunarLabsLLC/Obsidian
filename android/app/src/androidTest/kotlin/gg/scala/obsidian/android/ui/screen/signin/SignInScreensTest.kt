package gg.scala.obsidian.android.ui.screen.signin

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.FontScale
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.then
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.signin.AccountKit
import gg.scala.obsidian.android.signin.BrowserStep
import gg.scala.obsidian.android.signin.SelfHosted
import gg.scala.obsidian.android.signin.SignInState
import gg.scala.obsidian.android.ui.ObsidianApp
import gg.scala.obsidian.android.ui.inertActions
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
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
@RunWith(AndroidJUnit4::class)
class SignInScreensTest {
    @get:Rule
    val compose = createComposeRule()

    private var state by mutableStateOf(VaultUiState(route = Route.WELCOME))
    private val calls = mutableListOf<String>()

    @Test
    fun everyScreenKeepsItsKeysReachableAndItsTextWholeAtDoubleTextSize() = everyScreen(PHONE, fontScale = 2f)

    @Test
    fun everyScreenKeepsItsKeysReachableAndItsTextWholeOnATablet() = everyScreen(TABLET, fontScale = 1f)

    private fun everyScreen(size: DpSize, fontScale: Float) {
        show(size, fontScale)
        for ((key, screen) in SCREENS) {
            state = screen
            compose.waitForIdle()
            repeat(compose.onAllNodes(hasClickAction()).fetchSemanticsNodes().size) { index ->
                val control = compose.onAllNodes(hasClickAction())[index]
                if (hasAnyAncestor(hasScrollAction()).matches(control.fetchSemanticsNode())) control.performScrollTo()
                val node = control.fetchSemanticsNode()
                val density = node.layoutInfo.density.density
                val touch = node.touchBoundsInRoot
                val named = node.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } +
                    node.config.getOrNull(SemanticsProperties.ContentDescription).orEmpty()
                assertTrue("$key: an unnamed control", named.any(String::isNotBlank))
                assertTrue("$key: $named is ${touch.height / density} dp high", touch.height / density >= 47.5f)
                assertTrue("$key: $named is ${touch.width / density} dp wide", touch.width / density >= 47.5f)
            }
            compose.onAllNodes(hasText("", substring = true)).fetchSemanticsNodes().forEach { node ->
                val layouts = mutableListOf<TextLayoutResult>()
                node.config.getOrNull(SemanticsActions.GetTextLayoutResult)?.action?.invoke(layouts)
                layouts.filter { SemanticsActions.SetText !in node.config }.forEach {
                    val last = it.lineCount - 1
                    val cut = it.isLineEllipsized(last) || it.getLineBottom(last) > it.size.height + 1
                    assertTrue("$key: \"${it.layoutInput.text}\" is cut off", !cut)
                }
            }
            val button = compose.onNode(hasText(key) and hasClickAction())
            val scrolls = compose.onAllNodes(hasText(key) and hasClickAction() and hasAnyAncestor(hasScrollAction()))
            if (scrolls.fetchSemanticsNodes().isNotEmpty()) button.performScrollTo()
            button.assertIsDisplayed()
        }
    }

    @Test
    fun largeTextShowsALabelAboveEveryField() {
        state = FILLED.copy(signIn = FILLED.signIn.copy(server = "https://vault.example.com"))
        show(fontScale = 2f)
        for (label in listOf("Account ID", "Secret Key", "Master password")) {
            compose.onNode(hasText(label) and !hasSetTextAction()).performScrollTo().assertIsDisplayed()
        }
        state = VaultUiState(route = Route.INSTANCE, signIn = SignInState(selfHosted = true))
        compose.onNode(hasText("Instance URL") and !hasSetTextAction()).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun theWholeWarningAndBothActionsAreReachedByScrollingAtDoubleTextSize() {
        state = CONFIRM
        show(fontScale = 2f)
        val warning = compose.onNodeWithText("They can see your Account ID", substring = true)
        val use = compose.onNode(hasText("Use vault.example.com") and hasClickAction())
        use.performScrollTo().assertIsDisplayed()
        val bottom = warning.fetchSemanticsNode().boundsInRoot.bottom
        val gap = use.fetchSemanticsNode().run { (boundsInRoot.top - bottom) / layoutInfo.density.density }
        assertTrue("the last line ends at $bottom", bottom > 0)
        assertTrue("the action starts $gap dp below the warning", gap >= 16f)
        compose.onNode(hasText("Keep Moonstead") and hasClickAction()).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun theHostedWelcomeHasOneKeyAndTheSelfHostedOneNeverSaysMoonstead() {
        show()
        press("Continue with Moonstead")
        compose.onNodeWithText("Create an account").assertDoesNotExist()
        compose.onNodeWithText("Server: Moonstead", substring = true).assertExists()
        press("Change Instance URL")

        state = VaultUiState(route = Route.WELCOME, signIn = SELF_HOSTED)
        compose.onNodeWithText("Moonstead", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Server: vault.example.com", substring = true).assertExists()
        press("Create an account")
        press("Log in")
        assertEquals(listOf("continue", "instance", "create", "login"), calls)
    }

    @Test
    fun aWaitingBrowserStepCanOnlyBeCancelledAndAFailedOneIsAnnounced() {
        state = connect(BrowserStep.WAITING)
        show()
        compose.onNodeWithText("Waiting for Moonstead").assertIsNotEnabled()
        state = connect(BrowserStep.UNANSWERED).copy(error = UNANSWERED)
        compose.onNode(hasText(UNANSWERED) or hasContentDescription(UNANSWERED), useUnmergedTree = true).assertExists()
        assertTrue(
            compose.onAllNodes(
                SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite) or
                    SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Assertive),
            ).fetchSemanticsNodes().isNotEmpty(),
        )
        press("Try again")
        press("Cancel")
        assertEquals(listOf("retry", "cancel"), calls)
    }

    @Test
    fun theLogInFormAsksForTheAccountIdOnlyWhenSelfHosted() {
        state = VaultUiState(route = Route.SIGN_IN, signIn = SignInState(accountId = ACCOUNT))
        show()
        compose.onNodeWithContentDescription("Account ID").assertDoesNotExist()
        compose.onNodeWithText("Open vault").assertIsNotEnabled()
        compose.onNodeWithContentDescription("Secret Key").performTextInput("S1")
        compose.onNodeWithContentDescription("Master password").performTextInput("typed")
        press("Show Secret Key")
        state = FILLED
        compose.onNode(hasText("Secret Key") and !hasSetTextAction()).assertDoesNotExist()
        press("Open vault")
        press("Scan your recovery kit")

        state = VaultUiState(route = Route.SIGN_IN, signIn = SELF_HOSTED)
        compose.onNodeWithContentDescription("Account ID").performTextInput(ACCOUNT)
        compose.onNodeWithText("Moonstead", substring = true).assertDoesNotExist()
        assertEquals(listOf("S1", "toggle", "submit", "scan", ACCOUNT), calls)
    }

    @Test
    fun aRefusedSecretKeyIsReadWithItsField() {
        state = FILLED.copy(error = REFUSED_KEY, errorField = Field.SECRET_KEY)
        show()
        compose.onNodeWithText(REFUSED_KEY).assertExists()
        compose.onNodeWithContentDescription("Secret Key")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Error, REFUSED_KEY))
        compose.onNodeWithContentDescription("Master password")
            .assert(SemanticsMatcher.keyNotDefined(SemanticsProperties.Error))
    }

    @Test
    fun theServerIsOnlySwitchedAfterTheWarning() {
        state = VaultUiState(route = Route.INSTANCE, signIn = SignInState(selfHosted = true))
        show()
        compose.onNodeWithText("Self-hosted").assertIsSelected()
        compose.onNodeWithText("Check address").assertIsNotEnabled()
        compose.onNode(hasSetTextAction()).performTextInput("https://vault.example.com")
        press("Moonstead (default)")
        state = state.copy(signIn = state.signIn.copy(selfHosted = false))
        compose.onNodeWithText("Use Moonstead").assertIsEnabled()
        compose.onNode(hasSetTextAction()).assertDoesNotExist()

        state = CONFIRM
        compose.onNodeWithText("Only continue if you know who runs it.", substring = true).assertExists()
        press("Keep Moonstead")
        press("Use vault.example.com")
        assertEquals(listOf("https://vault.example.com", "hosted", "keep", "use"), calls)
    }

    @Test
    fun unlockNamesTheServerOfASyncedVaultOnly() {
        state = VaultUiState(route = Route.UNLOCK, syncedServer = "Moonstead")
        show()
        compose.onNodeWithText("Moonstead", substring = true).assertExists()
        state = VaultUiState(route = Route.UNLOCK)
        compose.onNodeWithText("Moonstead", substring = true).assertDoesNotExist()
        compose.onNodeWithText("This vault is on this device only.", substring = true).assertExists()
    }

    @Test
    fun theRecoveryKitShowsAllThreeKeysAndOffersNoCopy() {
        state = VaultUiState(
            route = Route.RECOVERY_KEY,
            recoveryKey = List(14) { "1A2B" }.joinToString("-"),
            kit = AccountKit(ACCOUNT, SECRET_KEY),
        )
        show()
        for (label in listOf("Save your recovery kit", "Account ID", "Secret Key", "Recovery Key")) {
            compose.onNode(hasText(label)).assertExists()
        }
        compose.onNodeWithText("Copy", substring = true).assertDoesNotExist()
    }

    private fun typed(value: String, change: (SignInState) -> SignInState) {
        calls += value
        state = state.copy(signIn = change(state.signIn))
    }

    private fun press(name: String) {
        compose.onNode((hasText(name, substring = true) or hasContentDescription(name)) and hasClickAction())
            .assertIsEnabled()
            .performClick()
    }

    private fun show(size: DpSize = PHONE, fontScale: Float = 1f) {
        val actions = inertActions(
            signIn = SignInActions(
                continueWithMoonstead = { calls += "continue" },
                createAccount = { calls += "create" },
                startLogIn = { calls += "login" },
                retryConnect = { calls += "retry" },
                cancel = { calls += "cancel" },
                accountId = { typed(it) { form -> form.copy(accountId = it) } },
                secretKey = { typed(it) { form -> form.copy(secretKey = it) } },
                toggleSecretKey = { calls += "toggle" },
                logIn = { calls += "submit" },
                scanKit = { calls += "scan" },
                changeInstance = { calls += "instance" },
                chooseSelfHosted = { calls += if (it) "self-hosted" else "hosted" },
                address = { typed(it) { form -> form.copy(address = it) } },
                useInstance = { calls += "use" },
                keepInstance = { calls += "keep" },
            ),
        )
        compose.setContent {
            DeviceConfigurationOverride(
                DeviceConfigurationOverride.ForcedSize(size) then DeviceConfigurationOverride.FontScale(fontScale),
            ) {
                ObsidianTheme { ObsidianApp(state, actions, ZoneOffset.UTC) }
            }
        }
    }

    private companion object {
        val PHONE = DpSize(360.dp, 640.dp)
        val TABLET = DpSize(1280.dp, 800.dp)
        const val ACCOUNT = "a734029c81df4b029e51f6a06b7c1e32"
        const val SECRET_KEY = "S1-ABCDE-ABCDE-ABCDE-ABCDE-ABCDE-ABCDE"
        const val UNANSWERED = "Moonstead did not answer.\nCheck your connection and try again."
        const val REFUSED_KEY = "This Secret Key is mistyped or belongs to another account."
        val SELF_HOSTED = SignInState(server = "https://vault.example.com")
        val FILLED = VaultUiState(
            route = Route.SIGN_IN,
            password = "typed",
            signIn = SignInState(accountId = ACCOUNT, secretKey = SECRET_KEY),
        )
        val CONFIRM = VaultUiState(
            route = Route.CONFIRM_INSTANCE,
            signIn = SignInState(checked = SelfHosted("https://vault.example.com", signUpOpen = true)),
        )

        fun connect(step: BrowserStep) = VaultUiState(route = Route.CONNECT, signIn = SignInState(step = step))

        val SCREENS = listOf(
            "Continue with Moonstead" to VaultUiState(route = Route.WELCOME),
            "Create an account" to VaultUiState(route = Route.WELCOME, signIn = SELF_HOSTED),
            "Waiting for Moonstead" to connect(BrowserStep.WAITING),
            "Try again" to connect(BrowserStep.UNANSWERED).copy(error = UNANSWERED),
            "Open vault" to FILLED,
            "Open vault" to FILLED.copy(error = REFUSED_KEY, errorField = Field.SECRET_KEY),
            "Log in" to FILLED.copy(signIn = FILLED.signIn.copy(server = "https://vault.example.com")),
            "Try again" to FILLED.copy(
                signIn = FILLED.signIn.copy(server = "https://vault.example.com", retry = true),
                error = "vault.example.com did not answer.\nCheck the address and your connection.",
            ),
            "Check address" to VaultUiState(
                route = Route.INSTANCE,
                signIn = SignInState(address = "http://vault.example.com"),
                error = "This address starts with http://, so the connection would not be encrypted.\n" +
                    "Obsidian needs an https:// address.",
                errorField = Field.ADDRESS,
            ),
            "Use vault.example.com" to CONFIRM,
            "Unlock" to VaultUiState(route = Route.UNLOCK, password = "typed", syncedServer = "Moonstead"),
        )
    }
}
