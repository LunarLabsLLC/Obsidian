package gg.scala.obsidian.android.ui.screen

import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.signin.SignInState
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.ui.brand.Padlock
import gg.scala.obsidian.android.ui.brand.Wordmark
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.screen.signin.SignInActions
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private val TOP_INSET = 100.dp
private val TOP_INSET_SHORT = 84.dp
private val SHORT = 820.dp
private val SHORTER = 720.dp
private val SHORTER_PADLOCK = 108.dp

@Composable
fun wideWindow(): Boolean = LocalConfiguration.current.screenWidthDp.dp >= Sizes.wideFrom

@Composable
private fun Stage(line: String, actions: @Composable ColumnScope.() -> Unit) =
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val viewport = maxHeight
        val wide = wideWindow()
        val height = LocalConfiguration.current.screenHeightDp.dp
        val short = height <= SHORT
        val top = when {
            wide -> (height * TOP_SHARE).coerceAtMost(TOP_MAX)
            short -> TOP_INSET_SHORT
            else -> TOP_INSET
        } - WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .heightIn(min = viewport)
                .padding(
                    start = Space.large,
                    end = Space.large,
                    top = top.coerceAtLeast(Space.none),
                    bottom = Space.large,
                ),
            verticalArrangement = Arrangement.SpaceBetween,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            if (!wide) Spacer(Modifier)
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Padlock(
                    when {
                        wide -> Sizes.unlockPadlock
                        height <= SHORTER -> SHORTER_PADLOCK
                        else -> Sizes.stagePadlock
                    },
                )
                Spacer(
                    Modifier.height(
                        when {
                            wide -> Space.roomy
                            short -> Space.medium
                            else -> Space.large
                        },
                    ),
                )
                Wordmark(if (wide) Sizes.unlockWordmark else Sizes.wordmark)
                Spacer(Modifier.height(Space.medium))
                Label(
                    value = line,
                    style = (if (wide) text.support else text.bodyLarge).copy(lineBreak = LineBreak.Heading),
                    color = colors.textSecondary,
                    align = TextAlign.Center,
                )
            }
            Column(
                modifier = Modifier.padding(top = Space.medium).widthIn(max = Sizes.formPane),
                content = actions,
            )
        }
    }

@Composable
fun WelcomeScreen(signIn: SignInState, busy: Boolean, actions: SignInActions) = Stage(
    line = "Your secrets. Your control.",
) {
    PrimaryButton(
        value = if (signIn.hosted) "Continue with Moonstead" else "Create an account",
        onClick = if (signIn.hosted) actions.continueWithMoonstead else actions.createAccount,
        modifier = Modifier.fillMaxWidth(),
        enabled = !busy,
        icon = if (signIn.hosted) R.drawable.ic_action_open else R.drawable.ic_key_enter,
    )
    if (signIn.hosted) {
        Caption(
            value = "Log in or create an account. It opens in your browser.",
            modifier = Modifier.fillMaxWidth().padding(top = Space.snug, bottom = Space.large + Space.tiny),
        )
    } else {
        QuietButton(
            value = "Log in",
            onClick = actions.startLogIn,
            modifier = Modifier.fillMaxWidth().padding(vertical = Space.passage),
            enabled = !busy,
            strong = true,
        )
    }
    Column(
        modifier = Modifier
            .align(Alignment.CenterHorizontally)
            .heightIn(min = Sizes.touchTarget)
            .clip(RoundedCornerShape(Radius.medium))
            .clickable(enabled = !busy, role = Role.Button, onClick = actions.changeInstance)
            .padding(horizontal = Space.snug),
        verticalArrangement = Arrangement.spacedBy(Space.hair, Alignment.CenterVertically),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Caption("Server: ${signIn.serverName}")
        Label("Change Instance URL", style = text.titleSmall, color = colors.textLink)
    }
}

@Composable
private fun Caption(value: String, modifier: Modifier = Modifier) = Label(
    value = value,
    modifier = modifier,
    style = text.support.copy(lineBreak = LineBreak.Heading),
    color = colors.textSecondary,
    align = TextAlign.Center,
)
