package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.ui.brand.Padlock
import gg.scala.obsidian.android.ui.brand.Wordmark
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private val TOP_INSET = 100.dp
private val TOP_INSET_SHORT = 84.dp
private val WIDE_GAP = 36.dp
private val SHORT = 820.dp
private val SHORTER = 720.dp
private val KEYBOARD_PADLOCK = 64.dp
private val SHORTER_PADLOCK = 108.dp
private val WELCOME_WIDE_PADLOCK = 144.dp
private val WELCOME_WIDE_WORDMARK = 208.dp

@Composable
fun wideWindow(): Boolean = LocalConfiguration.current.screenWidthDp.dp >= Sizes.wideFrom

@Composable
fun Stage(
    line: String,
    padlock: Dp,
    widePadlock: Dp,
    wordmark: Dp,
    modifier: Modifier = Modifier,
    actionGap: Dp = Space.small,
    actions: @Composable ColumnScope.() -> Unit,
) = BoxWithConstraints(modifier.fillMaxSize()) {
    val viewport = maxHeight
    val wide = wideWindow()
    val height = LocalConfiguration.current.screenHeightDp.dp
    val keyboard = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    val statusBar = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
    val inset = (if (height <= SHORT) TOP_INSET_SHORT else TOP_INSET) - statusBar
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = viewport)
                .padding(
                    start = Space.large,
                    end = Space.large,
                    bottom = if (keyboard) Space.medium else Space.large,
                ),
            verticalArrangement = if (wide) {
                Arrangement.spacedBy(WIDE_GAP, Alignment.CenterVertically)
            } else {
                Arrangement.SpaceBetween
            },
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            if (!wide) Spacer(Modifier.height(inset.coerceAtLeast(Space.none)))
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Padlock(
                    when {
                        keyboard -> KEYBOARD_PADLOCK
                        wide -> widePadlock
                        height <= SHORTER -> SHORTER_PADLOCK
                        else -> padlock
                    },
                )
                Spacer(Modifier.height(if (height <= SHORT) Space.medium else Space.large))
                Wordmark(wordmark)
                if (!keyboard) {
                    Spacer(Modifier.height(Space.medium))
                    Label(
                        line,
                        style = text.bodyLarge.copy(lineBreak = LineBreak.Heading),
                        color = colors.textSecondary,
                        align = TextAlign.Center,
                    )
                }
            }
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(actionGap),
                content = actions,
            )
        }
    }
}

@Composable
fun WelcomeScreen(onCreate: () -> Unit) {
    val wide = wideWindow()
    Stage(
        line = "Your secrets. Your control.",
        padlock = Sizes.stagePadlock,
        widePadlock = WELCOME_WIDE_PADLOCK,
        wordmark = if (wide) WELCOME_WIDE_WORDMARK else Sizes.wordmark,
        actionGap = Space.snug,
    ) {
        PrimaryButton(value = "Create a vault", onClick = onCreate, modifier = Modifier.fillMaxWidth())
        Label(
            value = "Your vault is encrypted on this device.",
            modifier = Modifier.fillMaxWidth(),
            style = text.support.copy(lineBreak = LineBreak.Heading),
            color = colors.textSecondary,
            align = TextAlign.Center,
        )
    }
}
