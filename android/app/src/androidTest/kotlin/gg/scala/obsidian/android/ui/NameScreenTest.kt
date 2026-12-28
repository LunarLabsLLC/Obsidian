package gg.scala.obsidian.android.ui

import android.content.res.Configuration
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.NameDraft
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.VaultIcon
import gg.scala.obsidian.ffi.VaultView
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.ZoneOffset

/**
 * @author Luna
 * @date 2026-12-27
 */
@RunWith(AndroidJUnit4::class)
class NameScreenTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private var state by mutableStateOf(VaultUiState(route = Route.LIST))
    private var window by mutableStateOf(phone)
    private var fontScale by mutableStateOf(1f)
    private val calls = mutableListOf<String>()

    @Test
    fun theMenuOffersRenameOnlyWhileAVaultIsOpen() {
        state = VaultUiState(route = Route.LIST, vaults = listOf(homelab))
        compose.setContent { App() }
        compose.onNodeWithText("All items").performClick()
        compose.onNodeWithText("Security check").assertIsDisplayed()
        assertEquals(listOf(1, 0), listOf("Show items from", "Recent").map(::reachable))
        compose.onNodeWithText("Rename vault").assertDoesNotExist()
        compose.onNodeWithContentDescription("Close").performClick()

        compose.runOnIdle { state = state.copy(selectedVaultId = homelab.id) }
        compose.onNodeWithText("Homelab").performClick()
        compose.onNodeWithText("Rename vault").performClick()
        compose.runOnIdle { assertEquals(listOf("rename"), calls) }
        compose.onNodeWithText("Show items from").assertDoesNotExist()
    }

    @Test
    fun everyControlIsReachableInEverySizeAndTheBackGestureLeaves() {
        state = naming(NameDraft("Lab", homelab.id, VaultIcon.SERVER, failure = "Not saved"))
        compose.setContent { App() }
        for (size in listOf(DpSize(320.dp, 600.dp), phone, tablet)) for (scale in listOf(1f, 2f)) {
            compose.runOnIdle {
                window = size
                fontScale = scale
                calls.clear()
            }
            compose.onNode(hasSetTextAction()).performScrollTo().assertIsDisplayed()
            compose.onNodeWithContentDescription("Server").performScrollTo().assertIsSelected()
            for (icon in listOf("Home", "Briefcase", "People", "Plane", "Vault")) {
                compose.onNodeWithContentDescription(icon).performScrollTo().assertIsDisplayed().performClick()
            }
            compose.onNodeWithText("Not saved").performScrollTo().assertIsDisplayed()
            compose.onNodeWithText("Save").assertIsDisplayed().performClick()
            compose.onNodeWithText("Cancel").performClick()
            compose.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
            compose.runOnIdle {
                assertEquals(listOf("HOME", "BRIEFCASE", "PEOPLE", "PLANE", "VAULT", "save", "leave", "leave"), calls)
            }
        }
    }

    @Test
    fun saveFollowsTheName() {
        val vault = NameDraft("Lab", homelab.id, VaultIcon.SERVER)
        compose.setContent { App() }
        fun show(draft: NameDraft) = compose.runOnIdle { state = naming(draft) }

        show(vault)
        compose.onNodeWithText("Save").assertIsEnabled()
        show(vault.copy(name = ""))
        compose.onNodeWithText("Give the vault a name.").assertIsDisplayed()
        compose.onNodeWithText("Save").assertIsNotEnabled()
        show(vault.copy(refused = "Too long"))
        compose.onNodeWithText("Too long").assertIsDisplayed()
        compose.onNodeWithText("Save").assertIsNotEnabled()
        show(vault.copy(saving = true))
        compose.onNodeWithText("Saving").assertIsDisplayed().assertIsNotEnabled()
        show(NameDraft(""))
        compose.onNodeWithText("Saving removes your name.").assertDoesNotExist()
        compose.onNodeWithText("Save").assertIsNotEnabled()
        show(NameDraft("", openedName = "Mara Demo"))
        compose.onNodeWithText("Saving removes your name.").assertIsDisplayed()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        compose.onNodeWithText("Save").assertIsEnabled()
    }

    private fun reachable(text: String): Int {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        automation.waitForIdle(300, 5_000)
        fun count(node: AccessibilityNodeInfo?): Int = if (node == null) {
            0
        } else {
            (if (node.text?.toString() == text) 1 else 0) + (0 until node.childCount).sumOf { count(node.getChild(it)) }
        }
        return count(automation.rootInActiveWindow)
    }

    @Composable
    private fun App() = DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window)) {
        CompositionLocalProvider(
            LocalDensity provides Density(LocalDensity.current.density, fontScale),
            LocalConfiguration provides Configuration(LocalConfiguration.current).apply {
                screenWidthDp = window.width.value.toInt()
            },
        ) {
            ObsidianTheme {
                ObsidianApp(
                    state,
                    inertActions(
                        renameVault = { calls += "rename" },
                        chooseVaultIcon = { calls += it.name },
                        saveName = { calls += "save" },
                        leaveName = { calls += "leave" },
                    ),
                    ZoneOffset.UTC,
                )
            }
        }
    }

    private fun naming(draft: NameDraft) =
        VaultUiState(route = Route.NAME, vaults = listOf(homelab), nameDraft = draft)

    private companion object {
        val phone = DpSize(412.dp, 915.dp)
        val tablet = DpSize(1280.dp, 800.dp)
        val homelab = VaultView("homelab", "Homelab", true, VaultIcon.SERVER)
    }
}
