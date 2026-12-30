package gg.scala.obsidian.android.ui.theme

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PixelMap
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.sp
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * @author Luna
 * @date 2026-12-28
 */
@RunWith(AndroidJUnit4::class)
class SecretTextTest {
    @get:Rule
    val compose = createComposeRule()

    private var parts by mutableStateOf(listOf(""))
    private var role by mutableStateOf<ObsidianTypography.() -> TextStyle>({ secret })

    @Before
    fun showParts() = compose.setContent {
        ObsidianTheme { Parts() }
    }

    @Test
    fun onlyTheZeroIsMarkedInTheMiddle() = roles.forEach { (name, style) ->
        assertTrue(name, markedInTheMiddle(style, "0"))
        assertFalse(name, markedInTheMiddle(style, "O"))
    }

    @Test
    fun charactersNeverJoin() = roles.forEach { (name, style) ->
        joining.forEach { value ->
            assertArrayEquals(
                "$name $value",
                draw(style, value.map(Char::toString)).buffer,
                draw(style, listOf(value)).buffer,
            )
        }
    }

    private fun markedInTheMiddle(style: ObsidianTypography.() -> TextStyle, value: String): Boolean {
        val pixels = draw(style, listOf(value))
        val inked = (0 until pixels.height).filter { y -> (0 until pixels.width).any { x -> pixels.inked(x, y) } }
        val middle = (inked.first() + inked.last()) / 2
        val row = (0 until pixels.width).map { pixels.inked(it, middle) }
        return row.zipWithNext().count { (before, after) -> !before && after } == 3
    }

    private fun PixelMap.inked(x: Int, y: Int) = this[x, y].luminance() < 0.5f

    private fun draw(style: ObsidianTypography.() -> TextStyle, shown: List<String>): PixelMap {
        compose.runOnIdle {
            role = style
            parts = shown
        }
        return compose.onNodeWithTag(DRAWN).captureToImage().toPixelMap()
    }

    @Composable
    private fun Parts() = Row(Modifier.testTag(DRAWN).background(Color.White)) {
        val style = text.role().copy(color = Color.Black, fontSize = 60.sp, lineHeight = 80.sp, letterSpacing = 0.sp)
        parts.forEach { BasicText(it, style = style) }
    }

    private companion object {
        const val DRAWN = "drawn"
        val roles = listOf<Pair<String, ObsidianTypography.() -> TextStyle>>(
            "secret" to { secret },
            "code" to { code },
            "keyText" to { keyText },
            "lastFour" to { lastFour },
        )
        val joining = listOf("!=", "->", "==", "||")
    }
}
