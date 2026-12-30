package gg.scala.obsidian.android.ui

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertWidthIsAtLeast
import androidx.compose.ui.test.assertWidthIsEqualTo
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.requestFocus
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.ZoneOffset

@RunWith(AndroidJUnit4::class)
class ItemActionsTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun sharedItemCopiesTheConcealedFieldOnceWithoutOfferingMutations() {
        val state = mutableStateOf(VaultUiState(route = Route.LIST, detail = detail))
        val copies = mutableListOf<Triple<String, String, ItemSummary>>()
        val actions = inertActions(
            editDetail = { error("Unexpected edit") },
            reveal = { error("Unexpected reveal") },
            copy = { name, label, item ->
                copies.add(Triple(name, label, item))
                state.value = state.value.copy(copied = name)
            },
        )
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(360.dp, 740.dp))) {
                ObsidianTheme { ObsidianApp(state.value, actions, ZoneOffset.UTC) }
            }
        }

        val custom = compose.onNode(isHeading() and hasText(summary.title))
            .fetchSemanticsNode().config[SemanticsActions.CustomActions]
        assertEquals(listOf("Copy password", "Copy email"), custom.map { it.label })
        compose.onNodeWithContentDescription("Edit").assertDoesNotExist()

        compose.onNodeWithContentDescription("Copy email").assertExists()
        compose.onNodeWithContentDescription("Show password").assertExists()
        compose.onNodeWithContentDescription("Copy password").assertIsDisplayed().performClick()

        compose.onNodeWithContentDescription("Password copied").assertIsDisplayed()
        compose.runOnIdle {
            val copy = Triple("password", "Password", summary)
            assertEquals(listOf(copy), copies)
            val copyPassword = custom.first()
            assertTrue(copyPassword.action())
            assertFalse(copyPassword.action())
            assertEquals(listOf(copy, copy), copies)
        }
    }

    @Test
    fun keyboardFocusStaysWhenAnEarlierFieldDisappears() {
        val state = mutableStateOf(VaultUiState(route = Route.LIST, detail = detail))
        lateinit var input: InputModeManager
        compose.setContent {
            input = LocalInputModeManager.current
            ObsidianTheme { ObsidianApp(state.value, inertActions(), ZoneOffset.UTC) }
        }
        compose.runOnIdle { assertTrue(input.requestInputMode(InputMode.Keyboard)) }
        compose.onNodeWithContentDescription("Copy email").requestFocus().assertIsFocused()

        compose.runOnIdle {
            state.value = state.value.copy(detail = detail.copy(fields = detail.fields.filter { it.name != "username" }))
        }
        compose.onNodeWithContentDescription("Copy email").assertIsFocused()
    }

    @Test
    fun theCodeTimerGrowsWithLargeText() {
        val fontScale = mutableStateOf(1f)
        val code = detail.copy(fields = listOf(ItemFieldView("totp", "totp", true, null, 30u)))
        compose.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale.value)) {
                ObsidianTheme {
                    ObsidianApp(VaultUiState(route = Route.LIST, detail = code), inertActions(), ZoneOffset.UTC)
                }
            }
        }
        val timer = compose.onNodeWithContentDescription("New code in", substring = true, useUnmergedTree = true)
        timer.assertWidthIsEqualTo(32.dp)
        compose.runOnIdle { fontScale.value = 2f }
        timer.assertWidthIsAtLeast(40.dp).assertHeightIsAtLeast(40.dp)
    }

    private companion object {
        val summary = ItemSummary("vault", "item", "login", "Example Mail", "", null, 0UL)
        val detail = ItemView(
            summary,
            listOf(
                ItemFieldView("email", "email", false, "demo@example.com"),
                ItemFieldView("password", "hidden", true, null),
                ItemFieldView("username", "text", false, "one"),
                ItemFieldView("username", "text", false, "two"),
                ItemFieldView("note", "multiline", false, ""),
                ItemFieldView("totp", "totp", true, null),
            ),
        )
    }
}
