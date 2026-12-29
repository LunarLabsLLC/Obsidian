package gg.scala.obsidian.android.ui

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.InterceptPlatformTextInput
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
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.GeneratorOptions
import gg.scala.obsidian.android.GeneratorState
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.BreachConsentState
import gg.scala.obsidian.ffi.BreachCoverageView
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityEntryView
import gg.scala.obsidian.ffi.SecurityFindingView
import gg.scala.obsidian.ffi.SecurityReportView
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.VaultView
import kotlinx.coroutines.awaitCancellation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
class CompactNavigationTest {
    @get:Rule
    val compose = createComposeRule()

    private val tab = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)
    private val first = ItemSummary("vault", "1", "login", "Login 1", "", null, 0UL)
    private val many = (1..40).map { first.copy(itemId = it.toString(), title = "Login $it") }

    private val source = "https://api.pwnedpasswords.com"
    private val pending = BreachPlanView(source, null, false, false, BreachConsentState.PENDING, 3u, 2u, 1uL)
    private val reused = SecurityFindingView(SecurityCheck.REUSED, null, false)
    private val weak = SecurityFindingView(SecurityCheck.WEAK, 1u, false)
    private val shop = SecurityEntryView(
        "vault", "Personal", "1", "Shop Example", "mara@example.com", "shop.example.com",
        true, listOf(reused, weak), listOf("2"),
    )

    private val opened = ItemView(first.copy(title = shop.title, updatedUnixSeconds = 1_796_601_600UL), emptyList())
    private val mail = shop.copy(itemId = "2", title = "Example Mail", findings = listOf(reused))

    @Test
    fun settingsOpenFromTheMenuAndKeepTheItemsQueryAndScroll() {
        val state = mutableStateOf(
            VaultUiState(
                route = Route.LIST,
                query = "Login",
                items = many,
            ),
        )
        val actions = inertActions(
            openSettings = { state.value = state.value.copy(route = Route.SETTINGS) },
            closeSettings = { state.value = state.value.copy(route = Route.LIST) },
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(320.dp, 600.dp))) {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                    ObsidianTheme(dark = true) {
                        ObsidianApp(state.value, actions, ZoneOffset.UTC)
                    }
                }
            }
        }

        compose.onNode(tab).assertDoesNotExist()
        compose.onNode(hasScrollToIndexAction()).performScrollToIndex(20)
        compose.onNodeWithText("Login 21").assertIsDisplayed()
        compose.openFromMenu("Settings")
        compose.onNodeWithText("Lock vault").performScrollTo().assertIsDisplayed()
        compose.onNode(tab).assertDoesNotExist()
        compose.onNodeWithText("All items").assertIsDisplayed().performClick()
        compose.onNodeWithText("Login").assertIsDisplayed()
        compose.onNodeWithText("Login 21").assertIsDisplayed()
    }

    @OptIn(ExperimentalComposeUiApi::class)
    @Test
    fun searchStaysPinnedBelowTheListAndTheHeadScrollsAwayInAShortWindow() {
        val window = mutableStateOf(DpSize(412.dp, 780.dp))
        val state = VaultUiState(
            route = Route.LIST,
            items = many,
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window.value)) {
                ObsidianTheme {
                    InterceptPlatformTextInput({ _, _ -> awaitCancellation() }) {
                        ObsidianApp(state, inertActions(), ZoneOffset.UTC)
                    }
                }
            }
        }

        val search = compose.onNodeWithContentDescription("Search")
        search.assertIsDisplayed().performClick()
        for ((height, headStays) in listOf(780.dp to true, 260.dp to false)) {
            compose.runOnIdle { window.value = DpSize(412.dp, height) }
            compose.onNode(hasScrollToIndexAction()).performScrollToIndex(20)
            search.assertIsDisplayed().assertIsFocused()
            assertTrue(height - search.getUnclippedBoundsInRoot().bottom < 48.dp)
            if (headStays) {
                compose.onNodeWithText("Recent").assertIsDisplayed()
            } else {
                compose.onNodeWithText("Recent").assertDoesNotExist()
            }
        }
    }

    @Test
    fun lockStaysOnScreenWhileAShortListScrolls() {
        val height = mutableStateOf(TALL)
        showResizable(mutableStateOf(VaultUiState(route = Route.LIST, items = many)), height)
        val list = compose.onNode(hasScrollToIndexAction())
        val lock = compose.onNodeWithContentDescription("Lock")
        list.performTouchInput { swipeUp(startY = centerY, endY = centerY - viewConfiguration.touchSlop - 4) }
        compose.runOnIdle { height.value = SHORT }
        lock.assertIsDisplayed()
        list.performScrollToIndex(20)
        lock.assertIsDisplayed()
        compose.onNodeWithText("Recent").assertDoesNotExist()
    }

    @Test
    fun lockAnswersWhenTheListChangesHeightDuringTheTap() {
        val height = mutableStateOf(SHORT)
        var locked = 0
        showResizable(
            mutableStateOf(VaultUiState(route = Route.LIST, items = listOf(first))),
            height,
            inertActions(lock = { locked++ }),
        )
        for ((tap, next) in listOf(TALL, SHORT).withIndex()) {
            compose.onNodeWithContentDescription("Lock").performTouchInput { down(center) }
            compose.runOnIdle { height.value = next }
            compose.onNodeWithContentDescription("Lock").performTouchInput { up() }
            compose.runOnIdle { assertEquals(tap + 1, locked) }
        }
    }

    @Test
    fun theVaultMenuStaysOpenWhenTheListGetsTall() {
        val height = mutableStateOf(SHORT)
        showResizable(mutableStateOf(VaultUiState(route = Route.LIST, items = listOf(first))), height)
        compose.onNodeWithText("All items").performClick()
        compose.runOnIdle { height.value = TALL }
        compose.onNodeWithText("Security check").assertIsDisplayed()
    }

    @Test
    fun theSortAndFilterMenusStayOpenWhenTheListGetsTall() {
        val height = mutableStateOf(SHORT)
        showResizable(mutableStateOf(VaultUiState(route = Route.LIST, items = listOf(first))), height)
        for ((menu, choice) in listOf("Sort items" to "Alphabetical", "Filter" to "Login")) {
            compose.runOnIdle { height.value = SHORT }
            compose.onNodeWithContentDescription(menu).performClick()
            compose.runOnIdle { height.value = TALL }
            compose.onNodeWithText(choice).assertIsDisplayed().performClick()
            compose.onNodeWithText(menu).assertDoesNotExist()
            compose.onNodeWithText(choice).assertIsDisplayed()
        }
    }

    @Test
    fun aLongNoticeAboveTheListIsNotCutOffWithLargeText() {
        val notice = "Device unlock was turned off. ".repeat(6)
        val state = VaultUiState(route = Route.LIST, items = many, deviceUnlockOff = notice)
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(320.dp, 640.dp))) {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                    ObsidianTheme { ObsidianApp(state, inertActions(), ZoneOffset.UTC) }
                }
            }
        }
        val layouts = mutableListOf<TextLayoutResult>()
        compose.onNodeWithText(notice).performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
        val text = layouts.single()
        assertFalse(text.isLineEllipsized(text.lineCount - 1))
        compose.onNodeWithContentDescription("Filter").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun dismissingAHalfScrolledNoticeShowsTheFirstRowButKeepsAPlaceInTheRows() {
        val quiet = VaultUiState(route = Route.LIST, items = many)
        val noticed = quiet.copy(deviceUnlockOff = "Device unlock was turned off. ".repeat(6))
        val state = mutableStateOf(quiet)
        val height = mutableStateOf(640.dp)
        val actions = inertActions(dismissDeviceUnlockOff = { state.value = quiet })
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(412.dp, height.value))) {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 1.3f)) {
                    ObsidianTheme { ObsidianApp(state.value, actions, ZoneOffset.UTC) }
                }
            }
        }
        val list = compose.onNode(hasScrollToIndexAction())
        val row = compose.onNodeWithText("Login 1")
        for (size in listOf(640.dp, 380.dp)) {
            compose.runOnIdle {
                height.value = size
                state.value = quiet
            }
            list.performScrollToIndex(0)
            val top = row.assertIsDisplayed().getUnclippedBoundsInRoot().top
            compose.runOnIdle { state.value = noticed }
            list.performSemanticsAction(SemanticsActions.ScrollBy) { it(0f, 100f) }
            compose.onNodeWithContentDescription("Dismiss").performClick()
            assertEquals(top, row.assertIsDisplayed().getUnclippedBoundsInRoot().top)

            compose.runOnIdle { state.value = noticed }
            list.performScrollToIndex(20)
            compose.runOnIdle { state.value = quiet }
            compose.onNodeWithText("Login 19").assertIsDisplayed()
        }
    }

    @Test
    fun whatIsAddedAtTheTopShowsUnlessTheListWasScrolled() {
        val state = mutableStateOf(VaultUiState(route = Route.LIST, items = many))
        val height = mutableStateOf(TALL)
        showResizable(state, height)
        fun add(title: String) {
            compose.runOnIdle { state.value = state.value.copy(route = Route.EDIT, draft = LoginDraft()) }
            compose.runOnIdle {
                val added = first.copy(itemId = title, title = title)
                state.value = state.value.copy(route = Route.LIST, draft = null, items = listOf(added) + state.value.items)
            }
        }

        add("First addition")
        compose.onNodeWithText("First addition").assertIsDisplayed()
        compose.runOnIdle { height.value = SHORT }
        compose.onNodeWithText("First addition").assertIsDisplayed()
        compose.runOnIdle { height.value = TALL }
        compose.runOnIdle {
            state.value = state.value.copy(syncOutcome = SyncNowOutcome.Maintenance("Back soon"), maintenanceEntry = 1L)
        }
        compose.onNodeWithText("Server maintenance").assertIsDisplayed()

        compose.onNode(hasScrollToIndexAction()).performScrollToIndex(20)
        val kept = compose.onNodeWithText("Login 19")
        val top = kept.assertIsDisplayed().getUnclippedBoundsInRoot().top
        add("Second addition")
        assertEquals(top, kept.assertIsDisplayed().getUnclippedBoundsInRoot().top)
    }

    private fun showResizable(
        state: State<VaultUiState>,
        height: State<Dp>,
        actions: VaultActions = inertActions(),
    ) = compose.setContent {
        DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(320.dp, height.value))) {
            ObsidianTheme {
                ObsidianApp(state.value, actions, ZoneOffset.UTC)
            }
        }
    }

    @Test
    fun tabletOpensNoItemUntilOneIsChosen() {
        val state = mutableStateOf(
            VaultUiState(route = Route.EDIT, draft = LoginDraft(), items = listOf(first), syncing = true),
        )
        val openedItems = mutableListOf<ItemSummary>()
        val actions = inertActions(open = {
            openedItems += it
            state.value = state.value.copy(detailLoading = true)
        })
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(800.dp, 800.dp))) {
                ObsidianTheme {
                    ObsidianApp(state.value, actions, ZoneOffset.UTC)
                }
            }
        }

        compose.runOnIdle { state.value = state.value.copy(route = Route.LIST, draft = null) }
        compose.runOnIdle { assertTrue(openedItems.isEmpty()) }
        compose.onNodeWithText(first.title).performClick()
        compose.runOnIdle { assertEquals(listOf(first), openedItems) }
    }

    @Test
    fun generatorStaysOpenAcrossTheTabletBreakpointAndRevealedOutputWraps() {
        val window = mutableStateOf(DpSize(799.dp, 780.dp))
        val generated = "a".repeat(64)
        val state = VaultUiState(
            route = Route.EDIT,
            draft = LoginDraft(title = "Draft"),
            generator = GeneratorState(GeneratorOptions(length = 64), ready = true, revealed = generated),
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window.value)) {
                ObsidianTheme(dark = false) {
                    ObsidianApp(state, inertActions(), ZoneOffset.UTC)
                }
            }
        }
        compose.onNodeWithText("Use password").assertIsDisplayed()
        compose.onNodeWithText(generated).assertIsDisplayed()
        compose.runOnIdle { window.value = DpSize(800.dp, 780.dp) }
        compose.onNodeWithText("Generator").assertIsDisplayed()
        compose.runOnIdle { window.value = DpSize(1280.dp, 420.dp) }
        compose.onNodeWithText("Use password").assertExists()
        compose.onNodeWithText(generated).assertIsDisplayed()
        compose.runOnIdle { window.value = DpSize(320.dp, 600.dp) }
        compose.onNodeWithText("Use password").assertIsDisplayed()
        val layouts = mutableListOf<TextLayoutResult>()
        compose.onNodeWithText(generated).assertIsDisplayed()
            .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
        assertTrue(layouts.single().lineCount > 1)
    }

    @Test
    fun usingTheEditorGeneratorRestoresPasswordFocusAndKeepsTheDirtyGuard() {
        val state = mutableStateOf(VaultUiState(route = Route.EDIT, draft = LoginDraft(title = "Draft")))
        val actions = inertActions(
            openGenerator = {
                state.value = state.value.copy(generator = GeneratorState(ready = true))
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
                    ObsidianApp(state.value, actions, ZoneOffset.UTC)
                }
            }
        }

        compose.onNodeWithContentDescription("Generate password").performScrollTo().performClick()
        compose.onNodeWithContentDescription("Password generated, hidden").assertIsDisplayed()
        compose.onNodeWithText("New login").performClick()
        compose.onNodeWithContentDescription("Password").assertIsFocused()
        compose.onNodeWithContentDescription("Generate password").performScrollTo().performClick()
        compose.onNodeWithText("Use password").performClick()
        compose.onNodeWithContentDescription("Password").assertIsFocused()
        compose.onNodeWithText("Cancel").performClick()
        compose.onNodeWithText("Keep editing").assertIsDisplayed()
    }

    @Test
    fun securityCheckUsesTheItemsStackAndNamesEachKeyboardAction() {
        val report = SecurityReportView(3u, listOf(
            shop,
            mail,
            shop.copy(itemId = "3", title = "Example Bank", findings = listOf(weak.copy(score = 2u, dismissed = true))),
        ))
        val state = mutableStateOf(VaultUiState(route = Route.LIST))
        val size = mutableStateOf(DpSize(392.dp, 760.dp))
        var toggled: SecurityFindingView? = null
        val actions = inertActions(
            closeDetail = { state.value = state.value.copy(detail = null) },
            openSecurity = { state.value = state.value.copy(securityOpen = true, report = report) },
            openFinding = { state.value = state.value.copy(detail = opened, editableVaultId = opened.summary.vaultId) },
            toggleFinding = { toggled = it },
            closeSecurity = { state.value = VaultUiState(route = Route.LIST) },
            openSettings = { state.value = state.value.copy(route = Route.SETTINGS) },
            closeSettings = { state.value = state.value.copy(route = Route.LIST) },
        )
        lateinit var input: InputModeManager
        compose.setContent {
            input = LocalInputModeManager.current
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(size.value)) {
                ObsidianTheme(dark = size.value.width >= 800.dp) {
                    ObsidianApp(state.value, actions, ZoneOffset.UTC)
                }
            }
        }
        val button = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button)
        compose.openFromMenu("Settings")
        compose.onNodeWithText("Security check").performScrollTo().assertIsDisplayed().performClick()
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
        compose.onNodeWithText("Security check").assertDoesNotExist()
    }

    @Test
    fun pendingAndDismissedFindingsNeverShowAnAllClear() {
        val state = mutableStateOf(VaultUiState(route = Route.LIST, securityOpen = true, busy = true))
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(320.dp, 600.dp))) {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                    ObsidianTheme(dark = true) {
                        ObsidianApp(state.value, inertActions(), ZoneOffset.UTC)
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
        compose.onNodeWithText("Breaches weren’t checked. Couldn’t prepare the check.").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Retry").performScrollTo().assertIsDisplayed()
        compose.runOnIdle {
            val entry = SecurityEntryView(
                "vault", "Personal", "1", "Shop Example", "", null, true,
                listOf(SecurityFindingView(SecurityCheck.WEAK, 1u, true)), emptyList(),
            )
            state.value = state.value.copy(report = SecurityReportView(1u, listOf(entry)))
        }
        compose.onNodeWithText("No weak or reused passwords found", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Dismissed").performScrollTo().assertIsDisplayed()
        compose.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Weak"))
        compose.onNodeWithText("Weak").assertIsDisplayed()
        compose.runOnIdle {
            state.value = state.value.copy(breachPlan = pending.copy(passwords = 1u, lookups = 1u))
        }
        compose.onNode(hasScrollToIndexAction()).performScrollToIndex(0)
        compose.onNodeWithText("Have I Been Pwned · 1 lookup").assertIsDisplayed()
        compose.onNodeWithText("How it works").performScrollTo().performClick()
        for (action in listOf("Allow and check", "Leave off")) {
            val layouts = mutableListOf<TextLayoutResult>()
            compose.onNodeWithText(action).performScrollTo().assertIsDisplayed()
            compose.onNodeWithText(action, useUnmergedTree = true)
                .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
            val layout = layouts.single()
            assertTrue(action, !layout.didOverflowHeight && (0 until layout.lineCount).none(layout::isLineEllipsized))
        }
    }

    @Test
    fun breachConsentAndCoverageUseTheCurrentPlanAcrossLayouts() {
        val approved = pending.copy(consent = BreachConsentState.ON)
        val hit = SecurityFindingView(SecurityCheck.BREACHED, null, false)
        val report = SecurityReportView(3u, listOf(shop, mail))
        val state = mutableStateOf(VaultUiState(
            route = Route.LIST, securityOpen = true, breachPlan = pending, report = report,
        ))
        val size = mutableStateOf(DpSize(320.dp, 600.dp))
        val dark = mutableStateOf(false)
        val calls = mutableListOf<BreachPlanView>()
        val actions = inertActions(
            checkBreaches = { calls += it },
            turnOffBreaches = { state.value = state.value.copy(breachPlan = it.copy(consent = BreachConsentState.OFF)) },
        )
        lateinit var input: InputModeManager
        compose.setContent {
            input = LocalInputModeManager.current
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(size.value)) {
                ObsidianTheme(dark = dark.value) {
                    ObsidianApp(state.value, actions, ZoneOffset.UTC)
                }
            }
        }
        compose.onNodeWithText("Have I Been Pwned · 2 lookups").assertIsDisplayed()
        compose.onNodeWithText("How it works").performClick()
        compose.onNodeWithText("first 5 characters", substring = true).assertIsDisplayed()
        compose.onNodeWithText(source, substring = true).assertIsDisplayed()
        compose.onNodeWithText(
            "The service sees your IP address, hash prefixes, lookup times and count. " +
                "It can tell that the lookups come from Obsidian and recognize repeated hash prefixes. " +
                "Obsidian remembers your choice for this source. Each check is manual.",
        ).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Leave off").performScrollTo().performClick()
        compose.onNodeWithText("How it works").performScrollTo().performClick()
        compose.runOnIdle {
            assertTrue(calls.isEmpty())
            assertTrue(input.requestInputMode(InputMode.Keyboard))
        }
        compose.onNodeWithText("Allow and check").performScrollTo()
            .performSemanticsAction(SemanticsActions.RequestFocus).assertIsFocused()
            .performKeyInput { pressKey(Key.Enter) }
        compose.runOnIdle {
            assertEquals(listOf(state.value.breachPlan), calls)
            dark.value = true
            state.value = state.value.copy(breachPlan = approved, runningCheck = approved)
        }
        compose.onNodeWithText(
            "Checking… If you lock or turn off checks, one lookup already under way may still be sent. " +
                "Its answer is discarded. No other lookups are sent for this check.",
        ).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Turn off").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Check now").assertDoesNotExist()
        val coverage = BreachCoverageView(source, 1u, null, true)
        val breached = shop.copy(findings = listOf(hit, reused, weak))
        compose.runOnIdle {
            state.value = state.value.copy(
                runningCheck = null, coverage = coverage, report = report.copy(entries = listOf(breached, mail)),
            )
        }
        compose.onNodeWithText("Try again").performScrollTo().assertIsDisplayed().performClick()
        compose.runOnIdle { assertEquals(approved, calls.last()) }
        compose.onNodeWithText("Breached · Reused · Weak").performScrollTo().assertIsDisplayed()
        compose.runOnIdle {
            size.value = DpSize(1024.dp, 720.dp)
            state.value = state.value.copy(
                detail = opened, coverage = coverage.copy(unchecked = 0u, incomplete = false, lastFinished = 1_796_601_600UL),
            )
        }
        compose.onNodeWithText("Last checked", substring = true).assertIsDisplayed()
        compose.onNodeWithContentDescription("Dismiss: Breached password").assertIsDisplayed()
        compose.runOnIdle {
            dark.value = false
            state.value = state.value.copy(
                coverage = state.value.coverage!!.copy(unchecked = 1u),
                report = report.copy(entries = listOf(breached.copy(editable = false))),
            )
        }
        compose.onNodeWithText("1 of 2 lookups still needed.").assertIsDisplayed()
        compose.onNodeWithText("Read-only vault").assertIsDisplayed()
        compose.onNodeWithText("Dismiss").assertDoesNotExist()
        compose.onNodeWithContentDescription("Edit").assertDoesNotExist()
    }

    @Test
    fun thePickerIncludesEmptyVaultsAndClosesOnLock() {
        val catalog = listOf(VaultView("vault", "Personal", true), VaultView("work", "Work", false))
        val initial = VaultUiState(route = Route.LIST, vaults = catalog, items = listOf(first))
        val state = mutableStateOf(initial)
        val actions = inertActions(
            selectVault = { id ->
                state.value = initial.copy(
                    selectedVaultId = id,
                    items = initial.items.filter { id == null || it.vaultId == id },
                )
            },
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(320.dp, 600.dp))) {
                ObsidianTheme(dark = true) {
                    ObsidianApp(state.value, actions, ZoneOffset.UTC)
                }
            }
        }

        compose.onNodeWithText("All items").performClick()
        choice("All items").assertIsSelected()
        choice("Personal").assertIsNotSelected()
        choice("Work").assertIsNotSelected().performClick()
        compose.onNodeWithText("This vault is empty").assertIsDisplayed()
        compose.onNodeWithText("Work").performClick()
        choice("Work").assertIsSelected()
        choice("All items").assertIsNotSelected().performClick()
        compose.onNodeWithText(first.title).assertIsDisplayed()
        compose.onNodeWithText("All items").performClick()
        choice("Work").performClick()
        compose.onNodeWithText("Work").performClick()
        compose.runOnIdle { state.value = VaultUiState(route = Route.UNLOCK) }
        compose.onNodeWithText("Show items from").assertDoesNotExist()
        compose.onNodeWithText("Work").assertDoesNotExist()
        compose.runOnIdle { state.value = initial }
        compose.onNodeWithText("All items").assertIsDisplayed()
        compose.onNodeWithText("Show items from").assertDoesNotExist()
    }

    @Test
    fun changingVaultsOnTabletRequiresDiscardingADirtyDraft() {
        val state = mutableStateOf(
            VaultUiState(
                route = Route.EDIT,
                vaults = listOf(VaultView("work", "Work", false)),
                draft = LoginDraft(title = "Tablet draft"),
                draftDirty = true,
            ),
        )
        val actions = inertActions(
            cancelDraft = { state.value = state.value.copy(route = Route.LIST, draft = null, draftDirty = false) },
            selectVault = { id ->
                assertEquals(Route.LIST, state.value.route)
                state.value = state.value.copy(selectedVaultId = id)
            },
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(800.dp, 800.dp))) {
                ObsidianTheme(dark = false) {
                    ObsidianApp(state.value, actions, ZoneOffset.UTC)
                }
            }
        }

        compose.runOnIdle { state.value = state.value.copy(draftSaving = true) }
        compose.onNodeWithText("All items").assertIsNotEnabled()
        compose.runOnIdle { state.value = state.value.copy(draftSaving = false) }
        compose.onNodeWithText("All items").performClick()
        compose.onNodeWithContentDescription("Close").performClick()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()
        compose.onNodeWithText("All items").performClick()
        choice("All items").performClick()
        compose.onNodeWithText("Keep editing").assertDoesNotExist()
        compose.onNodeWithText("All items").performClick()
        choice("Work").performClick()
        compose.onNodeWithText("Keep editing").performClick()
        compose.onNodeWithText("Tablet draft").assertIsDisplayed()
        compose.onNodeWithText("All items").performClick()
        choice("Work").performClick()
        compose.onNodeWithText("Discard").performClick()
        compose.onNodeWithText("Work").assertIsDisplayed()
        compose.onNodeWithText("Tablet draft").assertDoesNotExist()
    }

    private fun choice(name: String) = compose.onNode(
        SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton) and hasText(name),
    )

    private companion object {
        val TALL = 540.dp
        val SHORT = 300.dp
    }
}
