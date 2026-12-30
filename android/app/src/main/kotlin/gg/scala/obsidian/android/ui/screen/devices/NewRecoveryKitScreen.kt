package gg.scala.obsidian.android.ui.screen.devices

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.devices.DevicesState
import gg.scala.obsidian.android.devices.shownName
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.component.breakingAfterHyphens
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private const val LAST_FOUR = 4

@Composable
internal fun NewRecoveryKitScreen(state: VaultUiState, shown: DevicesState, actions: DevicesActions) = DevicePage(
    title = "Save your new recovery kit",
    shown = shown,
    action = {
        TwoActions(
            primary = "Save recovery kit",
            onPrimary = actions.saveKit,
            icon = R.drawable.ic_action_download,
            enabled = !state.busy,
            busy = state.busy,
            secondary = "I already saved it",
            onSecondary = actions.checkKit,
        )
    },
) {
    val removed = shown.target?.let { "${it.shownName} is removed. " }.orEmpty()
    Support("${removed}This kit replaces your old one. Only the Recovery Key in it is new.")
    Failure(state)
    KitValue("Account ID", shown.accountId.chunked(4).chunked(4).joinToString("\n") { it.joinToString(" ") }, Space.tiny)
    Divider()
    KitValue("New Recovery Key", breakingAfterHyphens(shown.recoveryKey), Space.small)
    Warning("Keep your old Recovery Key if you made encrypted backups before. Only the old key opens them.")
}

@Composable
private fun KitValue(label: String, value: String, bottom: Dp) = Column(
    modifier = Modifier.padding(bottom = bottom).semantics(mergeDescendants = true) {},
    verticalArrangement = Arrangement.spacedBy(Space.passage),
) {
    Label(label, style = text.fieldLabel, color = colors.textSecondary)
    Label(value, style = text.keyText)
}

@Composable
internal fun CheckNewRecoveryKitScreen(
    state: VaultUiState,
    shown: DevicesState,
    actions: DevicesActions,
    password: @Composable (String?, () -> Unit) -> Unit,
) = DevicePage(
    title = "Check your recovery kit",
    shown = shown,
    action = {
        TwoActions(
            primary = "Confirm",
            onPrimary = actions.confirmKit,
            icon = R.drawable.ic_action_confirm,
            enabled = state.canSubmitPassword && shown.lastFour.length == LAST_FOUR,
            busy = state.busy,
            secondary = "Show the kit again",
            onSecondary = actions.leave,
        )
    },
) {
    Support("Open the kit you saved and enter the last four characters of the Recovery Key.")
    val error = state.error.takeIf { state.errorField == Field.LAST_FOUR }
    FormField(label = "Last four characters", error = error, showLabel = false) { label ->
        TextInput(
            value = shown.lastFour,
            onValue = actions.lastFour,
            label = label,
            placeholder = label,
            secret = true,
            revealed = true,
            error = error,
            readOnly = state.busy,
        )
    }
    password(null, actions.confirmKit)
    Failure(state)
}
