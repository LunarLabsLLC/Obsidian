package gg.scala.obsidian.android.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Instant
import java.time.ZoneId

@RunWith(AndroidJUnit4::class)
class CopyAnnouncementTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun onlyTheCopyControlAnnouncesTheCopyAndNothingAnnouncesTheRevert() {
        var copied by mutableStateOf<String?>("password")
        compose.setContent {
            ObsidianTheme {
                ObsidianApp(
                    state = VaultUiState(
                        route = Route.LIST,
                        items = listOf(summary),
                        detail = view,
                        copied = copied,
                    ),
                    actions = inertActions(),
                    now = Instant.EPOCH,
                    zone = ZoneId.of("UTC"),
                )
            }
        }

        compose.onAllNodesWithContentDescription("Password copied").assertCountEquals(1)
        compose.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.LiveRegion))
            .assertCountEquals(1)

        copied = null
        compose.waitForIdle()

        compose.onAllNodesWithContentDescription("Password copied").assertCountEquals(0)
        compose.onNodeWithContentDescription("Copy password").assertIsDisplayed()
        compose.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.LiveRegion))
            .assertCountEquals(0)
    }

    private companion object {
        val summary = ItemSummary(
            vaultId = "vault-1",
            itemId = "item-1",
            kind = "login",
            title = "Fastmail",
            subtitle = "luna@mail.example",
            host = "mail.example.com",
            updatedUnixSeconds = 1_765_000_000UL,
        )
        val view = ItemView(
            summary = summary,
            fields = listOf(ItemFieldView("password", "password", true, null)),
        )
    }
}
