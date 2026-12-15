package gg.scala.obsidian.android.ui

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.GeneratorOptions
import gg.scala.obsidian.android.GeneratorState
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityFindingView
import gg.scala.obsidian.ffi.SecurityReportView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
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
class CompactNavigationTest {
    @get:Rule
    val compose = createComposeRule()

    private val tab = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)
    private val first = ItemSummary("vault", "1", "login", "Login 1", "", null, 0UL)

    @Test
    fun compactTabsRetainTheItemsQueryAndScrollAndStayOffNestedScreens() {
        val state = mutableStateOf(
            VaultUiState(
                route = Route.LIST,
                query = "Login",
                items = (1..40).map { first.copy(itemId = it.toString(), title = "Login $it") },
            ),
        )
        val actions = inertActions(
            openGenerator = { state.value = state.value.copy(route = Route.GENERATOR, generator = GeneratorState(false)) },
            closeGenerator = { state.value = state.value.copy(route = Route.LIST) },
            openSettings = { state.value = state.value.copy(route = Route.SETTINGS) },
            closeSettings = { state.value = state.value.copy(route = Route.LIST) },
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(320.dp, 600.dp))) {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                    ObsidianTheme(dark = true) {
                        ObsidianApp(state.value, actions, Instant.EPOCH, ZoneOffset.UTC)
                    }
                }
            }
        }

        destination("Items").assertIsSelected()
        compose.onNode(hasScrollToIndexAction()).performScrollToIndex(20)
        compose.onNodeWithText("Login 21").assertIsDisplayed()
        destination("Generator").performClick().assertIsSelected()
        destination("Settings").performClick().assertIsSelected()
        compose.onNodeWithText("All items").assertDoesNotExist()
        destination("Items").performClick().assertIsSelected()
        compose.onNodeWithText("Login").assertIsDisplayed()
        compose.onNodeWithText("Login 21").assertIsDisplayed()

        compose.runOnIdle { state.value = state.value.copy(detail = ItemView(first, emptyList())) }
        destination("Items").assertDoesNotExist()
        compose.runOnIdle {
            state.value = state.value.copy(route = Route.EDIT, draft = LoginDraft(title = "Draft"))
        }
        destination("Items").assertDoesNotExist()
        compose.runOnIdle { state.value = VaultUiState(route = Route.DEVICE_UNLOCK) }
        destination("Items").assertDoesNotExist()
        compose.runOnIdle { state.value = VaultUiState(route = Route.UNLOCK) }
        destination("Items").assertDoesNotExist()
    }

    @Test
    fun generatorStaysOpenAcrossTheTabletBreakpointAndRevealedOutputWraps() {
        val window = mutableStateOf(DpSize(799.dp, 780.dp))
        val generated = "a".repeat(64)
        val state = VaultUiState(
            route = Route.GENERATOR,
            generator = GeneratorState(false, GeneratorOptions(length = 64), ready = true, revealed = generated),
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window.value)) {
                ObsidianTheme(dark = false) {
                    ObsidianApp(state, inertActions(), Instant.EPOCH, ZoneOffset.UTC)
                }
            }
        }
        destination("Generator").assertIsSelected()
        compose.onNodeWithText(generated).assertIsDisplayed()
        compose.runOnIdle { window.value = DpSize(800.dp, 780.dp) }
        destination("Generator").assertDoesNotExist()
        compose.onNodeWithText("All items").assertIsDisplayed()
        compose.runOnIdle { window.value = DpSize(1280.dp, 420.dp) }
        compose.onNodeWithContentDescription("Search").assertDoesNotExist()
        compose.onNodeWithText(generated).assertIsDisplayed()
        compose.runOnIdle { window.value = DpSize(320.dp, 600.dp) }
        destination("Generator").assertIsSelected()
        val layouts = mutableListOf<TextLayoutResult>()
        compose.onNodeWithText(generated).assertIsDisplayed()
            .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
        assertTrue(layouts.single().lineCount > 1)
    }

    @Test
    fun usingTheEditorGeneratorRestoresPasswordFocusAndKeepsTheDirtyGuard() {
        val state = mutableStateOf(VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Draft")))
        val actions = inertActions(
            openGenerator = { editor ->
                state.value = state.value.copy(generator = GeneratorState(editor, ready = true))
            },
            closeGenerator = { state.value = state.value.copy(generator = null) },
            useGenerated = {
                state.value = state.value.copy(
                    generator = null,
                    draft = state.value.draft?.copy(password = "a".repeat(20)),
                    draftDirty = true,
                )
            },
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(412.dp, 780.dp))) {
                ObsidianTheme {
                    ObsidianApp(state.value, actions, Instant.EPOCH, ZoneOffset.UTC)
                }
            }
        }

        compose.onNodeWithText("Generate").performScrollTo().performClick()
        destination("Items").assertDoesNotExist()
        compose.onNodeWithContentDescription("Password hidden").assertIsDisplayed()
        compose.onNodeWithText("Cancel").performClick()
        compose.onNodeWithContentDescription("Password").assertIsFocused()
        compose.onNodeWithText("Generate").performScrollTo().performClick()
        compose.onNodeWithText("Use password").performScrollTo().performClick()
        compose.onNodeWithContentDescription("Password").assertIsFocused()
        compose.onNodeWithText("Cancel").performClick()
        compose.onNodeWithText("Keep editing").assertIsDisplayed()
    }

    @Test
    fun securityCheckUsesTheItemsStackAndNamesEachKeyboardAction() {
        val reused = SecurityFindingView(SecurityCheck.REUSED, null, false)
        val weak = SecurityFindingView(SecurityCheck.WEAK, 1u, false)
        val shop = SecurityEntryView(
            "vault", "Personal", "1", "Shop Example", "mara@example.com", "shop.example.com",
            true, listOf(reused, weak), listOf("2"),
        )
        val report = SecurityReportView(3u, listOf(
            shop,
            shop.copy(itemId = "2", title = "Example Mail", findings = listOf(reused)),
            shop.copy(itemId = "3", title = "Example Bank", findings = listOf(weak.copy(score = 2u, dismissed = true))),
        ))
        val state = mutableStateOf(VaultUiState(route = Route.LIST))
        val size = mutableStateOf(DpSize(392.dp, 760.dp))
        val opened = ItemView(first.copy(title = shop.title, updatedUnixSeconds = 1_796_601_600UL), emptyList())
        var toggled: SecurityFindingView? = null
        val actions = inertActions(
            closeDetail = { state.value = state.value.copy(detail = null) },
            openSecurity = { state.value = state.value.copy(securityOpen = true, report = report) },
            openFinding = { state.value = state.value.copy(detail = opened) },
            toggleFinding = { toggled = it },
            closeSecurity = { state.value = VaultUiState(route = Route.LIST) },
        )
        lateinit var input: InputModeManager
        compose.setContent {
            input = LocalInputModeManager.current
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(size.value)) {
                ObsidianTheme(dark = size.value.width >= 800.dp) {
                    ObsidianApp(state.value, actions, Instant.EPOCH, ZoneOffset.UTC)
                }
            }
        }
        val button = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button)
        compose.onNodeWithContentDescription("Security check").assertIsDisplayed().performClick()
        destination("Items").assertDoesNotExist()
        compose.onNodeWithText("Fair").assertIsDisplayed()
        compose.runOnIdle { assertTrue(input.requestInputMode(InputMode.Keyboard)) }
        compose.onNode(button and hasText("Reused · Weak")).performSemanticsAction(SemanticsActions.RequestFocus)
            .assertIsFocused().performKeyInput { pressKey(Key.Enter) }
        val dismiss = compose.onNodeWithContentDescription("Dismiss: Reused password")
        dismiss.assertIsDisplayed().performSemanticsAction(SemanticsActions.RequestFocus)
            .assertIsFocused().performKeyInput { pressKey(Key.Enter) }
        compose.onNodeWithText("Security check").performClick()
        compose.onNodeWithText("Reused · Weak").assertIsDisplayed()
        compose.runOnIdle {
            assertEquals(reused, toggled)
            size.value = DpSize(1024.dp, 720.dp)
        }
        dismiss.assertIsDisplayed()
        compose.runOnIdle {
            state.value = state.value.copy(busy = true)
        }
        dismiss.assertIsNotEnabled()
        compose.onNodeWithContentDescription("Edit").assertIsNotEnabled()
        compose.onNodeWithText("Reused · Weak").assertIsDisplayed()
        compose.runOnIdle {
            val hidden = shop.copy(findings = listOf(reused.copy(dismissed = true), weak))
            state.value = state.value.copy(busy = false, report = report.copy(entries = listOf(hidden)))
        }
        compose.onNodeWithContentDescription("Show again: Reused password").assertIsDisplayed().performClick()
        compose.runOnIdle {
            assertTrue(toggled!!.dismissed)
            state.value = state.value.copy(report = report.copy(entries = listOf(shop.copy(editable = false))))
        }
        compose.onNodeWithText("Read-only vault").assertIsDisplayed()
        compose.onNodeWithText("Dismiss").assertDoesNotExist()
        compose.onNodeWithContentDescription("Edit").assertDoesNotExist()
        compose.onNodeWithText("All items").performClick()
        compose.onNodeWithContentDescription("Security check").assertIsDisplayed()
    }

    @Test
    fun pendingAndDismissedFindingsNeverShowAnAllClear() {
        val state = mutableStateOf(VaultUiState(route = Route.LIST, securityOpen = true, busy = true))
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(320.dp, 600.dp))) {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                    ObsidianTheme(dark = true) {
                        ObsidianApp(state.value, inertActions(), Instant.EPOCH, ZoneOffset.UTC)
                    }
                }
            }
        }
        compose.onNodeWithText("Checking passwords…").assertIsDisplayed()
        compose.runOnIdle { state.value = state.value.copy(busy = false, error = "Try later") }
        compose.onNodeWithText("Try again").performScrollTo().assertIsDisplayed()
        compose.runOnIdle { state.value = state.value.copy(error = null, report = SecurityReportView(0u, emptyList())) }
        compose.onNodeWithText("No passwords yet").assertIsDisplayed()
        compose.runOnIdle { state.value = state.value.copy(report = SecurityReportView(1u, emptyList())) }
        compose.onNodeWithText("Breaches weren’t checked.").performScrollTo().assertIsDisplayed()
        compose.runOnIdle {
            val entry = SecurityEntryView(
                "vault", "Personal", "1", "Shop Example", "", null, true,
                listOf(SecurityFindingView(SecurityCheck.WEAK, 1u, true)), emptyList(),
            )
            state.value = state.value.copy(report = SecurityReportView(1u, listOf(entry)))
        }
        compose.onNodeWithText("No weak or reused passwords found").assertDoesNotExist()
        compose.onNodeWithText("Dismissed").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Weak").performScrollTo().assertIsDisplayed()
    }

    private fun destination(label: String) = compose.onNode(tab and hasText(label))
}
