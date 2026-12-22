package gg.scala.obsidian.android.ui.component

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import gg.scala.obsidian.android.ui.theme.Sizes
import java.util.Locale

private const val CORNER_PERCENT = 28
private const val LETTER_SCALE = 36f / 64f

private val tones = listOf(
    Color(0xFF28478B) to Color(0xFF365FC0),
    Color(0xFF403476) to Color(0xFF5C4D98),
    Color(0xFF155768) to Color(0xFF217084),
    Color(0xFF3D445D) to Color(0xFF5C6484),
)

internal fun loginTone(host: String?, title: String): Int {
    val name = (host?.ifEmpty { null } ?: title).lowercase(Locale.ROOT)
    var hash = 0u
    name.codePoints().forEach { hash = hash * 31u + it.toUInt() }
    return (hash % tones.size.toUInt()).toInt()
}

@Composable
fun LoginTile(title: String, host: String?, modifier: Modifier = Modifier, size: Dp = Sizes.tile) {
    val (back, front) = tones[loginTone(host, title)]
    val initial = title.trim().let { if (it.isEmpty()) "?" else it.take(Character.charCount(it.codePointAt(0))) }
    val letterSize = with(LocalDensity.current) { (size * LETTER_SCALE).toSp() }
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(CORNER_PERCENT))
            .clearAndSetSemantics {}
            .drawWithCache {
                val unit = this.size.width / 64f
                val fold = Path().apply {
                    lineTo(64 * unit, 0f)
                    lineTo(64 * unit, 23 * unit)
                    cubicTo(42 * unit, 44 * unit, 25 * unit, 28 * unit, 0f, 49 * unit)
                    close()
                }
                onDrawBehind {
                    drawRect(back)
                    drawPath(fold, front)
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        Label(
            initial.uppercase(Locale.ROOT),
            style = TextStyle(fontSize = letterSize, lineHeight = letterSize, fontWeight = FontWeight.Bold),
            color = Color.White,
        )
    }
}
