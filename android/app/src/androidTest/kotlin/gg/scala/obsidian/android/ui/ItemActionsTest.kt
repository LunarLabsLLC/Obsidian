package gg.scala.obsidian.android.ui

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.LoginDraft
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
import java.time.Instant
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
                ObsidianTheme { ObsidianApp(state.value, actions, Instant.EPOCH, ZoneOffset.UTC) }
            }
        }

        val custom = compose.onNode(isHeading() and hasText(summary.title))
            .fetchSemanticsNode().config[SemanticsActions.CustomActions]
        assertEquals(listOf("Copy password", "Copy email"), custom.map { it.label })
        compose.onNodeWithContentDescription("Edit").assertDoesNotExist()

        compose.onNodeWithContentDescription("More actions").performClick()
        sheet().assertIsDisplayed()
        compose.onNodeWithText("Copy username").assertDoesNotExist()
        compose.onNodeWithText("Copy note").assertDoesNotExist()
        compose.onNodeWithText("Copy one-time code").assertDoesNotExist()
        compose.onNodeWithText("Edit").assertDoesNotExist()
        compose.onNodeWithText("Delete").assertDoesNotExist()
        inSheet("Copy password").assertIsDisplayed().performClick()

        sheet().assertDoesNotExist()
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
    fun modalKeepsKeyboardFocusAndClosesWhenTheVaultChanges() {
        val state = mutableStateOf(
            VaultUiState(route = Route.LIST, detail = detail, editableVaultId = summary.vaultId),
        )
        val width = mutableStateOf(360.dp)
        var edited: ItemSummary? = null
        val actions = inertActions(editDetail = { item ->
            edited = item
            state.value = state.value.copy(route = Route.EDIT, draft = LoginDraft(itemId = item.itemId, title = item.title))
        })
        lateinit var input: InputModeManager
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(width.value, 740.dp))) {
                input = LocalInputModeManager.current
                ObsidianTheme(dark = width.value >= 800.dp) {
                    ObsidianApp(state.value, actions, Instant.EPOCH, ZoneOffset.UTC)
                }
            }
        }

        compose.runOnIdle { assertTrue(input.requestInputMode(InputMode.Keyboard)) }
        val more = compose.onNodeWithContentDescription("More actions")
        more.performSemanticsAction(SemanticsActions.RequestFocus)
            .performKeyInput { pressKey(Key.Enter) }
        val password = inSheet("Copy password").assertIsFocused()
        password.performKeyInput { pressKey(Key.DirectionUp) }
        val close = compose.onNodeWithContentDescription("Close").assertIsFocused()
        close.performKeyInput { pressKey(Key.DirectionUp) }
        compose.onNodeWithText("Edit").assertIsFocused().performKeyInput { pressKey(Key.Escape) }
        sheet().assertDoesNotExist()
        more.assertIsFocused().performKeyInput { pressKey(Key.Enter) }

        compose.runOnIdle { width.value = 1024.dp }
        sheet().assertIsDisplayed()
        compose.runOnIdle { state.value = state.value.copy(busy = true) }
        password.assertIsNotEnabled()
        close.assertIsFocused()
        compose.runOnIdle {
            state.value = state.value.copy(
                busy = false,
                detail = detail.copy(summary = summary.copy(vaultId = "different-vault")),
            )
        }
        sheet().assertDoesNotExist()
        compose.onNodeWithContentDescription("Edit").assertDoesNotExist()
        more.performClick()
        sheet().assertIsDisplayed()
        val beforeLock = state.value
        compose.runOnIdle { state.value = VaultUiState(route = Route.UNLOCK) }
        sheet().assertDoesNotExist()
        compose.runOnIdle { state.value = beforeLock.copy(detail = detail) }
        sheet().assertDoesNotExist()
        more.performClick()
        compose.onNodeWithText("Edit").performClick()
        sheet().assertDoesNotExist()
        compose.onNodeWithText("Edit login").assertIsDisplayed()
        compose.runOnIdle { assertEquals(summary, edited) }
    }

    private val pane = SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, "Item actions")

    private fun sheet() = compose.onNode(pane)

    private fun inSheet(label: String) = compose.onNode(hasText(label) and hasAnyAncestor(pane))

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
