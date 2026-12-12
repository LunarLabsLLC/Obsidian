package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun NewPasswordScreen(
    state: VaultUiState,
    onPassword: (String) -> Unit,
    onRepeat: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onSave: () -> Unit,
    onSkip: () -> Unit,
) = Column(
    modifier = Modifier
        .fillMaxSize()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = Space.large, vertical = Space.large),
    verticalArrangement = Arrangement.spacedBy(Space.roomy),
) {
    val ready = !state.busy && state.password.isNotEmpty() && state.repeat.isNotEmpty()
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Set a new master password")
        Label(
            value = "Your Recovery Key opened this vault. Choose a new master password to unlock " +
                "it from now on. It replaces the old one.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    NewPasswordFields(
        state = state,
        label = "New master password",
        repeatLabel = "Repeat new master password",
        onPassword = onPassword,
        onRepeat = onRepeat,
        onToggleReveal = onToggleReveal,
        onSubmit = { if (ready) onSave() },
    )
    Banner(
        icon = R.drawable.ic_status_info,
        value = "Your Recovery Key does not change and still opens this vault, so keep it. If " +
            "you skip this step, you will need it again whenever you cannot remember your " +
            "master password.",
        foreground = colors.statusInfoFg,
        background = colors.statusInfoBg,
        border = colors.statusInfoBorder,
    )
    Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
        PrimaryButton(
            value = if (state.busy) "Saving" else "Set master password",
            onClick = onSave,
            modifier = Modifier.fillMaxWidth(),
            enabled = ready,
        )
        QuietButton(
            value = "Not now",
            onClick = onSkip,
            modifier = Modifier.fillMaxWidth(),
            enabled = !state.busy,
        )
    }
}
