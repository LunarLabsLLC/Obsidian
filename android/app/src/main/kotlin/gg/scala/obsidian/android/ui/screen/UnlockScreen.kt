package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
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
    onUseRecoveryKey: () -> Unit,
    onDismissDeviceUnlockOff: () -> Unit,
    passwordFocus: FocusRequester = remember { FocusRequester() },
) = Column(
    modifier = Modifier
        .fillMaxSize()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = Space.large, vertical = Space.large),
    verticalArrangement = Arrangement.spacedBy(Space.roomy, Alignment.CenterVertically),
) {
    Glyph(R.drawable.ic_mark, null, size = Space.huge, tint = colors.textPrimary)
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Unlock Obsidian")
        Label(
            value = "This vault is on this device only.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    state.deviceUnlockOff?.let { DeviceUnlockOff(it, onDismissDeviceUnlockOff) }
    FormField(label = "Master password", error = state.error) { label ->
        TextInput(
            value = state.password,
            onValue = onPassword,
            label = label,
            secret = true,
            revealed = state.revealPassword,
            error = state.error,
            imeAction = ImeAction.Go,
            onSubmit = onUnlock,
            focus = passwordFocus,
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
                value = deviceUnlockLabel(state.biometricStrong),
                onClick = onBiometricUnlock,
                modifier = Modifier.fillMaxWidth(),
                icon = R.drawable.ic_state_biometric,
                enabled = !state.busy,
            )
        }
        if (state.recoveryOffered) {
            QuietButton(
                value = "Use Recovery Key",
                onClick = onUseRecoveryKey,
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.busy,
            )
        }
    }
}
