package gg.scala.obsidian.android.ui.screen.signin

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.brand.Padlock
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.screen.ActionBar
import gg.scala.obsidian.android.ui.screen.wideWindow
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private val PADLOCK = 36.dp

@Composable
internal fun SignInPage(
    title: String,
    back: String,
    onBack: () -> Unit,
    subtitle: String? = null,
    actionGap: Dp = Space.large,
    actionInFlow: Boolean = wideWindow(),
    action: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) = Column(Modifier.fillMaxSize().semantics { paneTitle = title }) {
    val wide = wideWindow()
    TopBar(
        back = back,
        onBack = onBack,
        actions = { Padlock(PADLOCK, Modifier.padding(end = if (wide) Space.snug else Space.tiny)) },
    )
    Column(
        modifier = Modifier
            .weight(1f)
            .align(Alignment.CenterHorizontally)
            .widthIn(max = Sizes.formPane + Space.large * 2)
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.large, vertical = Space.roomy),
    ) {
        Heading(title, style = text.pageTitle)
        if (subtitle != null) {
            Label(subtitle, Modifier.padding(top = Space.passage), text.fieldLabel, colors.textSecondary)
        }
        content()
        if (actionInFlow && action != null) {
            Spacer(Modifier.height(actionGap))
            action()
        }
    }
    if (!actionInFlow && action != null) {
        ActionBar(Modifier.align(Alignment.CenterHorizontally)) { action() }
    }
}

@Composable
internal fun largeText(): Boolean = LocalDensity.current.fontScale >= 1.3f

@Composable
internal fun Passage(value: String, modifier: Modifier = Modifier) = Label(
    value = value,
    modifier = modifier,
    style = text.support,
    color = colors.textSecondary,
)

@Composable
internal fun sentences(first: String, second: String): String = first + (if (wideWindow()) " " else "\n") + second

@Composable
internal fun FailureNotice(value: String, modifier: Modifier = Modifier) = Banner(
    icon = R.drawable.ic_status_danger,
    value = value,
    modifier = modifier,
    iconTint = colors.statusDangerFg,
    announce = true,
)

@Composable
internal fun VaultPasswordNotice(modifier: Modifier = Modifier) = Banner(
    icon = R.drawable.ic_status_info,
    value = "Your Moonstead account password never unlocks your vault.",
    modifier = modifier,
)
