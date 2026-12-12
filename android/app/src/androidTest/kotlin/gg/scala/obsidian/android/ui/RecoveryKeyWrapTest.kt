package gg.scala.obsidian.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.screen.RecoveryKeyScreen
import gg.scala.obsidian.android.ui.screen.RecoveryUnlockScreen
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class RecoveryKeyWrapTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun theShownKeyWrapsOnlyAfterHyphens() {
        show { RecoveryKeyScreen(GROUPED, onCopy = {}, onSaved = {}) }
        assertWholeGroups(hasText("1A2B", substring = true))
    }

    @Test
    fun theTypedKeyWrapsOnlyAfterHyphens() {
        val state = VaultUiState(
            route = Route.RECOVERY_UNLOCK,
            recoveryKey = GROUPED.replace("-", ""),
        )
        show { RecoveryUnlockScreen(state, {}, {}, {}) }
        assertWholeGroups(hasSetTextAction())
    }

    private fun show(screen: @Composable () -> Unit) = compose.setContent {
        val density = LocalDensity.current.density
        CompositionLocalProvider(LocalDensity provides Density(density, fontScale = 2f)) {
            ObsidianTheme { Box(Modifier.width(360.dp)) { screen() } }
        }
    }

    private fun assertWholeGroups(node: SemanticsMatcher) {
        val layouts = mutableListOf<TextLayoutResult>()
        compose.onNode(node).performSemanticsAction(SemanticsActions.GetTextLayoutResult) {
            it(layouts)
        }
        val layout = layouts.single()
        val lines = (0 until layout.lineCount).map { line ->
            layout.layoutInput.text.text
                .substring(layout.getLineStart(line), layout.getLineEnd(line))
                .replace("\u200B", "")
        }
        assertTrue("$lines", lines.size > 1)
        assertTrue("$lines", lines.dropLast(1).all { it.endsWith("-") })
    }

    private companion object {
        val GROUPED = List(14) { if (it % 2 == 0) "1A2B" else "C3D4" }.joinToString("-")
    }
}
