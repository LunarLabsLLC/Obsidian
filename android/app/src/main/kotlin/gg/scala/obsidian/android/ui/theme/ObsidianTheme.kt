package gg.scala.obsidian.android.ui.theme

import gg.scala.obsidian.android.R
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp

/**
 * @author Luna
 * @date 2026-12-11
 */
object Space {
    val none: Dp = 0.dp
    val hair: Dp = 2.dp
    val tiny: Dp = 4.dp
    val passage: Dp = 6.dp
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
    val bar: Dp = 56.dp
    val listBar: Dp = 64.dp
    val search: Dp = 48.dp
    val touchTarget: Dp = 48.dp
    val switchWidth: Dp = 48.dp
    val switchHeight: Dp = 28.dp
    val switchKnob: Dp = 22.dp
    val key: Dp = 52.dp
    val field: Dp = 52.dp
    val keyCap: Dp = 60.dp
        val fieldRow: Dp = 60.dp
    val fieldRowLarge: Dp = 80.dp
    val iconSmall: Dp = 16.dp
    val icon: Dp = 20.dp
    val iconNav: Dp = 18.dp
    val iconRow: Dp = 22.dp
    val iconLarge: Dp = 24.dp
    val tile: Dp = 44.dp
    val tileLarge: Dp = 64.dp
    val wideFrom: Dp = 600.dp
    val twoPaneFrom: Dp = 800.dp
    val stagePadlock: Dp = 120.dp
    val wordmark: Dp = 184.dp
    val unlockPadlock: Dp = 104.dp
    val unlockWordmark: Dp = 168.dp
    val listPane: Dp = 399.dp
    val formPane: Dp = 360.dp
    val keyPane: Dp = 440.dp
    val detailPane: Dp = 608.dp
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
    val scope: TextStyle,
    val pageTitle: TextStyle,
    val itemTitle: TextStyle,
    val rowTitle: TextStyle,
    val rowDetail: TextStyle,
    val group: TextStyle,
    val fieldValue: TextStyle,
    val hiddenValue: TextStyle,
    val navRow: TextStyle,
    val back: TextStyle,
    val toast: TextStyle,
    val timer: TextStyle,
)

@OptIn(ExperimentalTextApi::class)
private fun family(font: Int, vararg weights: Int) = FontFamily(
    weights.map {
        Font(font, FontWeight(it), variationSettings = FontVariation.Settings(FontVariation.weight(it)))
    },
)

private val inter = family(R.font.inter, 400, 500, 600, 700)

private val secretText = TextStyle(
    fontFamily = family(R.font.jetbrains_mono, 400, 500, 600),
    fontFeatureSettings = "calt 0",
)

private val wholeLine = LineHeightStyle(LineHeightStyle.Alignment.Center, LineHeightStyle.Trim.None)

private val typography = ObsidianTypography(
    caption = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.1.sp,
    ),
    label = TextStyle(fontFamily = inter, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = (-0.02).em),
    bodySmall = TextStyle(fontFamily = inter, fontWeight = FontWeight.Normal, fontSize = 13.sp, lineHeight = 20.sp, letterSpacing = (-0.018).em),
    body = TextStyle(fontFamily = inter, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = (-0.017).em),
    bodyLarge = TextStyle(fontFamily = inter, fontWeight = FontWeight.Normal, fontSize = 16.sp, lineHeight = 24.sp, letterSpacing = (-0.015).em),
    titleSmall = TextStyle(fontFamily = inter, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = (-0.017).em),
    title = TextStyle(fontFamily = inter, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 24.sp, letterSpacing = (-0.015).em),
    heading = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.2).sp,
    ),
    display = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.4).sp,
    ),
    secret = secretText.copy(
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    code = secretText.copy(
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 20.sp,
    ),
    stepTitle = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Bold,
        fontSize = 28.sp,
        lineHeight = 34.sp,
        letterSpacing = (-0.6).sp,
    ),
    action = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.SemiBold,
        fontSize = 17.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.2).sp,
        lineBreak = LineBreak.Heading,
    ),
    quietAction = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Medium,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        lineBreak = LineBreak.Heading,
        letterSpacing = (-0.016).em,
    ),
    fieldLabel = TextStyle(fontFamily = inter, fontWeight = FontWeight.Medium, fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = (-0.017).em, lineHeightStyle = wholeLine),
    support = TextStyle(fontFamily = inter, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = (-0.017).em, lineHeightStyle = wholeLine),
    receiptTitle = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Bold,
        fontSize = 17.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.2).sp,
    ),
    keyText = secretText.copy(
        fontWeight = FontWeight.Medium,
        fontSize = 15.sp,
        lineHeight = 24.sp,
    ),
    lastFour = secretText.copy(
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        lineHeight = 36.sp,
        letterSpacing = 11.sp,
    ),
    scope = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Bold,
        fontSize = 32.sp,
        lineHeight = 40.sp,
        letterSpacing = (-0.05).em,
        lineHeightStyle = wholeLine,
    ),
    pageTitle = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 31.2.sp,
        letterSpacing = (-0.045).em,
        lineHeightStyle = wholeLine,
    ),
    itemTitle = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Bold,
        fontSize = 28.sp,
        lineHeight = 33.6.sp,
        letterSpacing = (-0.05).em,
        lineHeightStyle = wholeLine,
    ),
    rowTitle = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.SemiBold,
        fontSize = 17.sp,
        lineHeight = 23.8.sp,
        letterSpacing = (-0.014).em,
        lineHeightStyle = wholeLine,
    ),
    rowDetail = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 21.sp,
        letterSpacing = (-0.016).em,
        lineHeightStyle = wholeLine,
    ),
    group = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.4.sp,
        letterSpacing = (-0.02).em,
        lineHeightStyle = wholeLine,
    ),
    fieldValue = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Medium,
        fontSize = 17.sp,
        lineHeight = 29.75.sp,
        letterSpacing = (-0.014).em,
        lineHeightStyle = wholeLine,
    ),
    hiddenValue = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Medium,
        fontSize = 17.6.sp,
        lineHeight = 29.75.sp,
        letterSpacing = (0.114).em,
        lineHeightStyle = wholeLine,
    ),
    navRow = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.015).em,
        lineHeightStyle = wholeLine,
    ),
    back = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Medium,
        fontSize = 17.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.014).em,
        lineHeightStyle = wholeLine,
    ),
    toast = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 19.6.sp,
        letterSpacing = (-0.017).em,
        lineHeightStyle = wholeLine,
    ),
    timer = TextStyle(
        fontFamily = inter,
        fontWeight = FontWeight.Bold,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = (-0.02).em,
        lineHeightStyle = wholeLine,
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

