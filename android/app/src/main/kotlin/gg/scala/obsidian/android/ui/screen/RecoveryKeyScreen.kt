package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.breakingAfterHyphens
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.android.vault.SensitiveClipboard

@Composable
fun RecoveryKeyScreen(
    recoveryKey: String,
    onCopy: () -> Unit,
    onSaved: () -> Unit,
) = Column(
    modifier = Modifier
        .fillMaxSize()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = Space.large, vertical = Space.large),
    verticalArrangement = Arrangement.spacedBy(Space.roomy),
) {
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Save your Recovery Key")
        Label(
            value = "Write it down or store it somewhere only you can reach. Obsidian shows " +
                "it each time you unlock until you confirm you saved it, and not again " +
                "after that.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    Label(
        value = breakingAfterHyphens(recoveryKey),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(Radius.medium))
            .background(colors.bgInset)
            .border(1.dp, colors.borderDefault, RoundedCornerShape(Radius.medium))
            .padding(Space.snug),
        style = text.secret,
    )
    Banner(
        icon = R.drawable.ic_status_info,
        value = "The Recovery Key alone opens this vault. It is how you get back in if you forget " +
            "your master password.",
        foreground = colors.statusInfoFg,
        background = colors.statusInfoBg,
        border = colors.statusInfoBorder,
    )
    Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
        SecondaryButton(
            value = "Copy Recovery Key",
            onClick = onCopy,
            modifier = Modifier.fillMaxWidth(),
            icon = R.drawable.ic_action_copy,
        )
        Label(
            value = "Obsidian clears the copy after " +
                "${SensitiveClipboard.CLEAR_AFTER_SECONDS} seconds while it runs.",
            style = text.bodySmall,
            color = colors.textSecondary,
        )
    }
    PrimaryButton(
        value = "I saved it",
        onClick = onSaved,
        modifier = Modifier.fillMaxWidth(),
    )
}
