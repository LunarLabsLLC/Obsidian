package gg.scala.obsidian.android.ui

import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Instant
import java.time.ZoneId

@RunWith(AndroidJUnit4::class)
class RevealedSecretTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun aRevealedPasswordOnCreateKeepsTheWindowOutOfRecents() = revealedOn(Route.CREATE)

    @Test
    fun aRevealedPasswordOnUnlockKeepsTheWindowOutOfRecents() = revealedOn(Route.UNLOCK)

    private fun revealedOn(route: Route) {
        compose.setContent {
            ObsidianTheme {
                ObsidianApp(
                    state = VaultUiState(route = route, password = TYPED, revealPassword = true),
                    actions = inertActions(),
                    now = Instant.EPOCH,
                    zone = ZoneId.of("UTC"),
                )
            }
        }
        compose.onNodeWithText(TYPED).assertIsDisplayed()
        val secure = compose.activity.window.attributes.flags and
            WindowManager.LayoutParams.FLAG_SECURE != 0
        assertTrue("$route showed a revealed password without FLAG_SECURE", secure)
    }

    private companion object {
        const val TYPED = "correct horse battery"
    }
}
