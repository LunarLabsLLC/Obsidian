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
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.PasswordStrength

@Composable
fun CreateVaultScreen(
    state: VaultUiState,
    onPassword: (String) -> Unit,
    onRepeat: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onCreate: () -> Unit,
) = Column(
    modifier = Modifier
        .fillMaxSize()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = Space.large, vertical = Space.large),
    verticalArrangement = Arrangement.spacedBy(Space.roomy),
) {
    Glyph(R.drawable.ic_mark, null, size = Space.huge, tint = colors.textPrimary)
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Label("Create your vault", style = text.display)
        Label(
            value = "This vault stays on this phone. Nothing is sent to a server.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    FormField(
        label = "Master password",
        hint = "At least 12 characters, rated Fair or better. Several unrelated words work well.",
        error = state.error,
    ) {
        TextInput(
            value = state.password,
            onValue = onPassword,
            secret = true,
            revealed = state.revealPassword,
            invalid = state.error != null,
            trailing = {
                RevealToggle(
                    revealed = state.revealPassword,
                    noun = "master password",
                    onToggle = onToggleReveal,
                    revealIcon = R.drawable.ic_action_reveal,
                    concealIcon = R.drawable.ic_action_conceal,
                )
            },
        )
    }
    if (state.password.isNotEmpty()) {
        Label(
            value = "Strength: ${rating(state.strength)}",
            style = text.label,
            color = if (state.strength == PasswordStrength.WEAK) {
                colors.statusDangerFg
            } else {
                colors.statusSuccessFg
            },
        )
    }
    FormField(label = "Repeat master password") {
        TextInput(
            value = state.repeat,
            onValue = onRepeat,
            secret = true,
            revealed = state.revealPassword,
            imeAction = ImeAction.Go,
            onSubmit = onCreate,
        )
    }
    Banner(
        icon = R.drawable.ic_status_info,
        value = "Your master password is never sent anywhere. If you forget it, you need the " +
            "Recovery Key from the next step.",
        foreground = colors.statusInfoFg,
        background = colors.statusInfoBg,
        border = colors.statusInfoBorder,
    )
    PrimaryButton(
        value = if (state.busy) "Creating" else "Create vault",
        onClick = onCreate,
        modifier = Modifier.fillMaxWidth(),
        enabled = !state.busy && state.password.isNotEmpty() && state.repeat.isNotEmpty(),
    )
}

private fun rating(strength: PasswordStrength?): String = when (strength) {
    PasswordStrength.WEAK -> "Weak"
    PasswordStrength.FAIR -> "Fair"
    PasswordStrength.STRONG -> "Strong"
    PasswordStrength.VERY_STRONG -> "Very strong"
    null -> "unrated"
}
