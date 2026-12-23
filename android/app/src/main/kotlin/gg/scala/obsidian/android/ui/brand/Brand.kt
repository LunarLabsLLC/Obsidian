package gg.scala.obsidian.android.ui.brand

import androidx.annotation.DrawableRes
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.VectorPath
import androidx.compose.ui.graphics.vector.toPath
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.theme.LocalDarkTheme
import gg.scala.obsidian.android.ui.theme.colors

private val markLight = arrayOf(
    0f to Color(0xFFD6B8FF),
    0.32f to Color(0xFF9456F0),
    0.63f to Color(0xFF5E22B8),
    1f to Color(0xFF2C0B62),
)

private val markDark = arrayOf(
    0f to Color(0xFFE6D3FF),
    0.32f to Color(0xFFB184FF),
    0.63f to Color(0xFF8446EA),
    1f to Color(0xFF5A22B4),
)

@Composable
private fun Artwork(@DrawableRes id: Int, modifier: Modifier, fill: Brush? = null) {
    val vector = ImageVector.vectorResource(id)
    val shapes = remember(vector) {
        vector.root.filterIsInstance<VectorPath>().map { it.pathData.toPath() to it.fill }
    }
    Canvas(modifier) {
        scale(size.width / vector.viewportWidth, size.height / vector.viewportHeight, pivot = Offset.Zero) {
            shapes.forEach { (path, own) -> (fill ?: own)?.let { drawPath(path, it) } }
        }
    }
}

@Composable
fun Padlock(size: Dp, modifier: Modifier = Modifier, deep: Boolean = false) {
    val stops = if (LocalDarkTheme.current && !deep) markDark else markLight
    val fill = remember(stops) {
        Brush.linearGradient(*stops, start = Offset(181f, 16f), end = Offset(331f, 486f))
    }
    Artwork(R.drawable.brand_mark_parts, modifier.size(size), fill)
}

@Composable
fun Folds(modifier: Modifier = Modifier) = Artwork(R.drawable.brand_folds, modifier)

@Composable
fun Seam(color: Color, modifier: Modifier = Modifier) =
    Artwork(R.drawable.brand_seam, modifier, SolidColor(color))

@Composable
fun Wordmark(width: Dp, modifier: Modifier = Modifier) {
    val tint = if (LocalDarkTheme.current) Color.White else colors.textPrimary
    Image(
        painter = painterResource(R.drawable.brand_wordmark),
        contentDescription = null,
        modifier = modifier
            .width(width)
            .semantics {
                contentDescription = "Obsidian"
                heading()
            },
        contentScale = ContentScale.FillWidth,
        colorFilter = ColorFilter.tint(tint),
    )
}
