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
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun ChangeDeviceUnlockScreen(
    state: VaultUiState,
    onBack: () -> Unit,
    onPassword: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onTurnOn: () -> Unit,
    onTurnOff: () -> Unit,
) = Column(modifier = Modifier.fillMaxSize()) {
    val on = state.protection != null
    val submit = if (on) onTurnOff else onTurnOn
    val ready = !state.busy && state.password.isNotEmpty()
    TopBar(back = "Settings", onBack = onBack)
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.large, vertical = Space.large),
        verticalArrangement = Arrangement.spacedBy(Space.roomy),
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
            Heading(if (on) "Turn off device unlock" else "Turn on device unlock")
            Label(
                value = "Enter your master password to confirm.",
                style = text.body,
                color = colors.textSecondary,
            )
        }
        FormField(
            label = "Master password",
            error = state.error,
            urgent = state.errorField != Field.PASSWORD,
        ) { label ->
            TextInput(
                value = state.password,
                onValue = onPassword,
                label = label,
                secret = true,
                revealed = state.revealPassword,
                error = state.error,
                imeAction = ImeAction.Go,
                onSubmit = { if (ready) submit() },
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
            value = when {
                on -> if (state.busy) "Turning off" else "Turn off"
                state.busy -> "Turning on"
                else -> "Turn on"
            },
            onClick = submit,
            modifier = Modifier.fillMaxWidth(),
            enabled = ready,
            busy = state.busy,
        )
    }
}
