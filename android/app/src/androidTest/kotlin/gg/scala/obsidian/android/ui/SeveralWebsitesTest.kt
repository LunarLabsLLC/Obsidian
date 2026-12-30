package gg.scala.obsidian.android.ui

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.UriHandler
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.ZoneOffset

/**
 * @author Luna
 * @date 2026-12-29
 */
@RunWith(AndroidJUnit4::class)
class SeveralWebsitesTest {
    @get:Rule
    val compose = createComposeRule()

    private val state = mutableStateOf(VaultUiState(route = Route.LIST, detail = detail))
    private val opened = mutableListOf<String>()
    private val copied = mutableListOf<String>()
    private val revealed = mutableListOf<String>()

    @Before
    fun showTheDetails() {
        val actions = inertActions(
            reveal = { key ->
                revealed += key
                state.value = state.value.copy(revealedField = key, revealedValue = "secret of $key")
            },
            copy = { key, _, _ ->
                copied += key
                state.value = state.value.copy(copied = key)
            },
        )
        val links = object : UriHandler {
            override fun openUri(uri: String) {
                opened += uri
            }
        }
        compose.setContent {
            CompositionLocalProvider(LocalUriHandler provides links) {
                ObsidianTheme { ObsidianApp(state.value, actions, ZoneOffset.UTC) }
            }
        }
    }

    private fun tap(description: String, index: Int = 0) =
        compose.onAllNodesWithContentDescription(description)[index].performScrollTo().performClick()

    @Test
    fun everyWebsiteIsShownOnceAndOpensItsOwnAddress() {
        websites.forEach { site ->
            compose.onAllNodesWithText(site.value!!.removePrefix("https://")).assertCountEquals(1)
        }
        compose.onAllNodesWithContentDescription("Open website").assertCountEquals(websites.size)
        websites.indices.forEach { tap("Open website", it) }
        compose.runOnIdle { assertEquals(websites.map { it.value }, opened) }
    }

    @Test
    fun copyTakesTheWebsiteItStandsNextTo() {
        compose.onAllNodesWithContentDescription("Copy website").assertCountEquals(3)
        tap("Copy website-2")
        compose.onAllNodesWithContentDescription("Copied").assertCountEquals(1)
        tap("Copy website", 1)
        compose.onAllNodesWithContentDescription("Copied").assertCountEquals(1)
        compose.onNodeWithContentDescription("Copy website-2").assertExists()
        compose.runOnIdle { assertEquals(listOf("website-2", "b"), copied) }
    }

    @Test
    fun showRevealsOnlyTheFieldItStandsNextTo() {
        compose.onAllNodesWithContentDescription("Show code").assertCountEquals(2)
        tap("Show code", 1)
        compose.onNodeWithText("secret of e").performScrollTo().assertIsDisplayed()
        compose.onAllNodesWithContentDescription("Hide code").assertCountEquals(1)
        compose.onAllNodesWithContentDescription("Show code").assertCountEquals(1)
        compose.runOnIdle {
            assertEquals(listOf("e"), revealed)
            state.value = state.value.copy(revealedField = null, revealedValue = null, expiredReveal = "e")
        }
        compose.onAllNodesWithContentDescription("code hidden", useUnmergedTree = true).assertCountEquals(1)
    }

    @Test
    fun theCopyBarTakesTheSavedPassword() {
        val fields = listOf(
            ItemFieldView("password", "hidden", true, null, id = "saved"),
            ItemFieldView("password", "text", false, "hint", id = "hint"),
        )
        state.value = state.value.copy(detail = detail.copy(fields = fields))
        compose.onAllNodesWithContentDescription("Copy password")[1].performClick()
        compose.onNodeWithContentDescription("Password copied").assertExists()
        compose.runOnIdle { assertEquals(listOf("saved"), copied) }
    }

    @Test
    fun onlyAWebAddressWithAHostOpens() {
        val fields = listOf(
            "dock.example.com/path",
            "HTTPS://quay.example.com",
            "ftp://dock.example.com",
            "javascript:alert(1)",
            "data:text/html,x",
            "\\\\dock.example.com",
            "https://:8080",
            "https://not a website",
        ).mapIndexed { index, value -> ItemFieldView("website-$index", "url", false, value) }
        state.value = state.value.copy(detail = detail.copy(fields = fields))
        fields.forEach { compose.onAllNodesWithText(it.value!!.removePrefix("HTTPS://")).assertCountEquals(1) }
        compose.onAllNodesWithContentDescription("Open website").assertCountEquals(2)
        repeat(2) { tap("Open website", it) }
        compose.runOnIdle {
            assertEquals(listOf("https://dock.example.com/path", "https://quay.example.com"), opened)
        }
    }

    private companion object {
        val websites = listOf(
            ItemFieldView("url", "url", false, "https://harbour.example.com", id = "a"),
            ItemFieldView("url", "url", false, "https://orchard.example.com", id = "b"),
            ItemFieldView("website-2", "url", false, "https://quay.example.com", id = "c"),
        )
        val detail = ItemView(
            ItemSummary("vault", "item", "login", "Example Mail", "", null, 0UL),
            websites + listOf(
                ItemFieldView("code", "hidden", true, null, id = "d"),
                ItemFieldView("code", "hidden", true, null, id = "e"),
                ItemFieldView("url", "hidden", true, null, id = "f"),
            ),
        )
    }
}
