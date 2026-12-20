package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space

private val UNLOCK_WIDE_PADLOCK = 112.dp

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
    passwordFirst: Boolean = false,
) {
    var usePassword by rememberSaveable { mutableStateOf(passwordFirst) }
    var asked by remember { mutableStateOf(false) }
    LaunchedEffect(state.error) { if (state.error != null) usePassword = true }
    LaunchedEffect(state.busy) {
        if (asked && !state.busy) {
            asked = false
            usePassword = true
        }
    }
    val deviceFirst = state.biometricOffered && !usePassword
    val deviceLabel = deviceUnlockLabel(state.biometricStrong)
    val unlocking = state.busy
    val deviceUnlock: () -> Unit = {
        asked = true
        onBiometricUnlock()
    }
    val unlock: () -> Unit = {
        if (state.password.isEmpty()) passwordFocus.requestFocus() else onUnlock()
    }
    Stage(
        line = if (state.resuming) {
            "Unlock to continue with the backup."
        } else {
            "This vault is on this device only."
        },
        padlock = Sizes.stagePadlock,
        widePadlock = UNLOCK_WIDE_PADLOCK,
        wordmark = Sizes.wordmark,
        modifier = Modifier.semantics { paneTitle = "Unlock Obsidian" },
        actionGap = Space.medium,
    ) {
        state.deviceUnlockOff?.let { DeviceUnlockOff(it, onDismissDeviceUnlockOff) }
        if (deviceFirst) {
            PrimaryButton(
                value = if (unlocking) "Unlocking" else deviceLabel,
                onClick = deviceUnlock,
                modifier = Modifier.fillMaxWidth(),
                enabled = !unlocking,
                busy = unlocking,
                icon = if (state.biometricStrong) R.drawable.ic_state_biometric else R.drawable.ic_action_lock,
            )
            QuietButton(
                value = "Use master password",
                onClick = { usePassword = true },
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.busy,
            )
        } else {
            FormField(label = "Master password", error = state.error, showLabel = false) { label ->
                TextInput(
                    value = state.password,
                    onValue = onPassword,
                    label = label,
                    placeholder = label,
                    secret = true,
                    revealed = state.revealPassword,
                    error = state.error,
                    imeAction = ImeAction.Go,
                    onSubmit = unlock,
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
            PrimaryButton(
                value = if (state.busy) "Unlocking" else "Unlock",
                onClick = unlock,
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.busy,
                busy = state.busy,
            )
            if (state.biometricOffered) {
                QuietButton(
                    value = deviceLabel,
                    onClick = deviceUnlock,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !state.busy,
                )
            }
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
