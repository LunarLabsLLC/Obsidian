package gg.scala.obsidian.android.ui.screen.signin

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.NavRow
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.theme.Space

@Composable
fun InstanceScreen(state: VaultUiState, actions: SignInActions) {
    val signIn = state.signIn
    val ready = !state.busy && (!signIn.selfHosted || signIn.address.isNotBlank())
    SignInPage(
        title = "Change Instance URL",
        back = "Cancel",
        onBack = actions.keepInstance,
        action = {
            PrimaryButton(
                value = if (signIn.selfHosted) "Check address" else "Use Moonstead",
                onClick = actions.checkAddress,
                modifier = Modifier.fillMaxWidth(),
                enabled = ready,
                busy = state.busy,
            )
        },
    ) {
        Passage(
            value = "An instance is the Obsidian server that keeps\nyour encrypted vault.",
            modifier = Modifier.padding(top = Space.medium),
        )
        Column(Modifier.padding(top = Space.tiny).selectableGroup()) {
            NavRow(
                icon = R.drawable.ic_action_lock,
                label = "Moonstead (default)",
                onClick = { actions.chooseSelfHosted(false) },
                selected = !signIn.selfHosted,
            )
            NavRow(
                icon = R.drawable.ic_item_server,
                label = "Self-hosted",
                onClick = { actions.chooseSelfHosted(true) },
                divided = true,
                selected = signIn.selfHosted,
            )
        }
        if (signIn.selfHosted) {
            val error = state.error.takeIf { state.errorField == Field.ADDRESS }
            FormField(
                label = "Instance URL",
                modifier = Modifier.padding(top = Space.small),
                error = error,
                hint = ADDRESS_HINT.takeIf { error == null },
                showLabel = largeText(),
            ) { name ->
                TextInput(
                    value = signIn.address,
                    onValue = actions.address,
                    label = name,
                    placeholder = "https://",
                    error = error,
                    readOnly = state.busy,
                    keyboard = KeyboardType.Uri,
                    imeAction = ImeAction.Go,
                    onSubmit = { if (ready) actions.checkAddress() },
                )
            }
        }
    }
}

private const val ADDRESS_HINT =
    "Ask the person who runs the server for this address.\nIt must start with https://."
