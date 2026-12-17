package gg.scala.obsidian.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.DpRect
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.ui.component.DiscardActions
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * @author Luna
 * @date 2026-12-16
 */
@RunWith(AndroidJUnit4::class)
class DiscardActionsTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun theActionsSitSideBySideWhenBothLabelsFitOnOneLine() {
        val (keep, discard) = show(fontScale = 1f)
        assertEquals(keep.top.value, discard.top.value, 0.5f)
        assertEquals((keep.right - keep.left).value, (discard.right - discard.left).value, 1f)
        assertTrue("$keep $discard", keep.right < discard.left)
    }

    @Test
    fun keepEditingComesFirstOnTheRightInRightToLeftLayouts() {
        val (keep, discard) = show(fontScale = 1f, direction = LayoutDirection.Rtl)
        assertEquals(keep.top.value, discard.top.value, 0.5f)
        assertTrue("$keep $discard", discard.right < keep.left)
    }

    @Test
    fun theActionsStackWithKeepEditingFirstWhenALabelWouldWrap() {
        val (keep, discard) = show(fontScale = 2f)
        assertEquals(ROW.value, (keep.right - keep.left).value, 1f)
        assertEquals(ROW.value, (discard.right - discard.left).value, 1f)
        assertEquals(8f, (discard.top - keep.bottom).value, 1f)
    }

    private fun show(
        fontScale: Float,
        direction: LayoutDirection = LayoutDirection.Ltr,
    ): Pair<DpRect, DpRect> {
        compose.setContent {
            val density = LocalDensity.current.density
            CompositionLocalProvider(
                LocalDensity provides Density(density, fontScale),
                LocalLayoutDirection provides direction,
            ) {
                ObsidianTheme { Box(Modifier.width(ROW)) { DiscardActions({}, {}) } }
            }
        }
        return compose.onNodeWithText("Keep editing").getUnclippedBoundsInRoot() to
            compose.onNodeWithText("Discard").getUnclippedBoundsInRoot()
    }

    private companion object {
        val ROW = 280.dp
    }
}
