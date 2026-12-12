package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun UnlockScreen(
    state: VaultUiState,
    onPassword: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onUnlock: () -> Unit,
    onBiometricUnlock: () -> Unit,
) = Column(
    modifier = Modifier
        .fillMaxSize()
        .padding(horizontal = Space.large, vertical = Space.large),
    verticalArrangement = Arrangement.spacedBy(Space.roomy, Alignment.CenterVertically),
) {
    Glyph(R.drawable.ic_mark, null, size = Space.huge, tint = colors.textPrimary)
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Label("Unlock Obsidian", style = text.display)
        Label("This vault is on this phone only.", style = text.body, color = colors.textSecondary)
    }
    FormField(label = "Master password", error = state.error) {
        TextInput(
            value = state.password,
            onValue = onPassword,
            secret = true,
            revealed = state.revealPassword,
            invalid = state.error != null,
            imeAction = ImeAction.Go,
            onSubmit = onUnlock,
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
    Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
        PrimaryButton(
            value = if (state.busy) "Unlocking" else "Unlock",
            onClick = onUnlock,
            modifier = Modifier.fillMaxWidth(),
            enabled = !state.busy && state.password.isNotEmpty(),
        )
        if (state.biometricOffered) {
            SecondaryButton(
                value = "Unlock with biometrics",
                onClick = onBiometricUnlock,
                modifier = Modifier.fillMaxWidth(),
                icon = R.drawable.ic_state_biometric,
                enabled = !state.busy,
            )
        }
    }
    Label(
        value = "This phone unlocks without a connection.",
        style = text.bodySmall,
        color = colors.textSecondary,
    )
}
