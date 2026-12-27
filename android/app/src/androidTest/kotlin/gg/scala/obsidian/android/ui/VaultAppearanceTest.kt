package gg.scala.obsidian.android.ui

import android.view.View
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.core.view.drawToBitmap
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.VaultIcon
import gg.scala.obsidian.ffi.VaultView
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.ZoneOffset

/**
 * @author Luna
 * @date 2026-12-26
 */
@RunWith(AndroidJUnit4::class)
class VaultAppearanceTest {
    @get:Rule
    val compose = createComposeRule()

    private var state by mutableStateOf(VaultUiState(route = Route.LIST))
    private var window by mutableStateOf(phone)
    private var fontScale by mutableStateOf(1f)
    private var dark by mutableStateOf(false)
    private lateinit var view: View

    @Test
    fun theItemShowsTheIconOfItsVaultAndOnlyItsNameIsRead() {
        val opened = VaultUiState(route = Route.LIST, vaults = listOf(personal), detail = ItemView(mail, emptyList()))
        state = opened
        compose.setContent { App() }

        everywhere {
            val default = shot()
            val (home, plane) = listOf(VaultIcon.HOME, VaultIcon.PLANE).map { icon ->
                compose.runOnIdle { state = opened.copy(vaults = listOf(personal.copy(icon = icon))) }
                compose.onAllNodesWithText("Vault A").onLast().assertIsDisplayed()
                compose.onNodeWithText("Login").assertIsDisplayed()
                shot()
            }
            assertTrue(default.sameAs(home))
            assertFalse(default.sameAs(plane))
            compose.runOnIdle { state = opened }
        }
    }

    @Test
    fun settingsShowTheAccountNameOnlyWhenThereIsOne() {
        val settings = VaultUiState(route = Route.SETTINGS)
        state = settings
        compose.setContent { App() }

        everywhere {
            compose.onNodeWithContentDescription("Account:", substring = true).assertDoesNotExist()
            for (name in listOf("Mara Demo", "Mara Demo ".repeat(12).trim())) {
                compose.runOnIdle { state = settings.copy(accountName = name) }
                compose.onNodeWithContentDescription("Account: $name").performScrollTo().assertIsDisplayed()
                compose.onAllNodesWithText("MD").assertCountEquals(0)
                compose.onNodeWithText("Appearance").performScrollTo().assertIsDisplayed()
            }
            compose.runOnIdle { state = settings }
        }
    }

    @Test
    fun aRowReadsItsFindingTogetherWithItsTitle() {
        state = VaultUiState(
            route = Route.LIST,
            items = listOf(mail, shop),
            findings = mapOf(
                (mail.vaultId to mail.itemId) to SecurityCheck.REUSED,
                (shop.vaultId to shop.itemId) to SecurityCheck.BREACHED,
            ),
        )
        compose.setContent { App() }

        everywhere {
            compose.onNode(hasText(mail.title) and hasText("Reused")).assertIsDisplayed().assertHeightIsAtLeast(90.dp)
            compose.onNode(hasText(shop.title) and hasText("Breached")).assertIsDisplayed()
        }
    }

    @Composable
    private fun App() = DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window)) {
        view = LocalView.current
        CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale)) {
            ObsidianTheme(dark = dark) { ObsidianApp(state, inertActions(), ZoneOffset.UTC) }
        }
    }

    private fun everywhere(check: () -> Unit) {
        for (size in listOf(phone, tablet)) for (scale in listOf(1f, 2f)) for (night in listOf(false, true)) {
            compose.runOnIdle {
                window = size
                fontScale = scale
                dark = night
            }
            check()
        }
    }

    private fun shot() = compose.runOnIdle { view.drawToBitmap() }

    private companion object {
        val phone = DpSize(412.dp, 915.dp)
        val tablet = DpSize(1280.dp, 800.dp)
        val personal = VaultView("vault", "Vault A", true)
        val mail = ItemSummary("vault", "1", "login", "Example Mail", "mara.demo@example.com", "mail.example.com", 0UL)
        val shop = ItemSummary("vault", "2", "login", "Shop Example", "mara.demo@example.com", "shop.example.com", 0UL)
    }
}
