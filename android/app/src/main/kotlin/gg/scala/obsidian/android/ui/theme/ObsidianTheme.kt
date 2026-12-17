package gg.scala.obsidian.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * @author Luna
 * @date 2026-12-11
 */
object Space {
    val none: Dp = 0.dp
    val hair: Dp = 2.dp
    val tiny: Dp = 4.dp
    val small: Dp = 8.dp
    val snug: Dp = 12.dp
    val medium: Dp = 16.dp
    val roomy: Dp = 20.dp
    val large: Dp = 24.dp
    val xlarge: Dp = 32.dp
    val huge: Dp = 48.dp
}

/**
 * @author Luna
 * @date 2026-12-11
 */
object Radius {
    val tiny: Dp = 2.dp
    val small: Dp = 4.dp
    val medium: Dp = 6.dp
    val large: Dp = 8.dp
    val xlarge: Dp = 12.dp
    val field: Dp = 14.dp
    val key: Dp = 16.dp
}

/**
 * @author Luna
 * @date 2026-12-11
 */
object Sizes {
    val bar: Dp = 52.dp
    val touchTarget: Dp = 48.dp
    val switchWidth: Dp = 48.dp
    val switchHeight: Dp = 28.dp
    val switchKnob: Dp = 22.dp
    val key: Dp = 52.dp
    val field: Dp = 52.dp
    val keyCap: Dp = 60.dp
    val row: Dp = 60.dp
    val fieldRow: Dp = 60.dp
    val fieldRowWide: Dp = 64.dp
    val iconSmall: Dp = 16.dp
    val icon: Dp = 20.dp
    val iconLarge: Dp = 24.dp
    val tile: Dp = 40.dp
    val tileLarge: Dp = 56.dp
    val wideFrom: Dp = 600.dp
    val twoPaneFrom: Dp = 800.dp
    val stagePadlock: Dp = 120.dp
    val wordmark: Dp = 184.dp
    val listPane: Dp = 380.dp
    val formPane: Dp = 360.dp
    val keyPane: Dp = 440.dp
    val editPane: Dp = 560.dp
    val detailPane: Dp = 720.dp
}

/**
 * @author Luna
 * @date 2026-12-11
 */
data class ObsidianTypography(
    val caption: TextStyle,
    val label: TextStyle,
    val bodySmall: TextStyle,
    val body: TextStyle,
    val bodyLarge: TextStyle,
    val titleSmall: TextStyle,
    val title: TextStyle,
    val heading: TextStyle,
    val display: TextStyle,
    val secret: TextStyle,
    val code: TextStyle,
    val stepTitle: TextStyle,
    val action: TextStyle,
    val quietAction: TextStyle,
    val fieldLabel: TextStyle,
    val support: TextStyle,
    val receiptTitle: TextStyle,
    val keyText: TextStyle,
    val lastFour: TextStyle,
)

private val typography = ObsidianTypography(
    caption = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.1.sp,
    ),
    label = TextStyle(fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp),
    bodySmall = TextStyle(fontWeight = FontWeight.Normal, fontSize = 13.sp, lineHeight = 20.sp),
    body = TextStyle(fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontWeight = FontWeight.Normal, fontSize = 16.sp, lineHeight = 24.sp),
    titleSmall = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 20.sp),
    title = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 24.sp),
    heading = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.2).sp,
    ),
    display = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.4).sp,
    ),
    secret = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    code = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 20.sp,
    ),
    stepTitle = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 28.sp,
        lineHeight = 34.sp,
        letterSpacing = (-0.6).sp,
    ),
    action = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 17.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.2).sp,
        lineBreak = LineBreak.Heading,
    ),
    quietAction = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        lineBreak = LineBreak.Heading,
    ),
    fieldLabel = TextStyle(fontWeight = FontWeight.Medium, fontSize = 14.sp, lineHeight = 20.sp),
    support = TextStyle(fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp),
    receiptTitle = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 17.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.2).sp,
    ),
    keyText = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Medium,
        fontSize = 15.sp,
        lineHeight = 24.sp,
    ),
    lastFour = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        lineHeight = 36.sp,
        letterSpacing = 11.sp,
    ),
)

val LocalObsidianColors = staticCompositionLocalOf { obsidianDark }
val LocalObsidianTypography = staticCompositionLocalOf { typography }
val LocalDarkTheme = staticCompositionLocalOf { false }

val colors: ObsidianColors
    @Composable get() = LocalObsidianColors.current

val text: ObsidianTypography
    @Composable get() = LocalObsidianTypography.current

@Composable
fun ObsidianTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    CompositionLocalProvider(
        LocalObsidianColors provides if (dark) obsidianDark else obsidianLight,
        LocalObsidianTypography provides typography,
        LocalDarkTheme provides dark,
        content = content,
    )
}

