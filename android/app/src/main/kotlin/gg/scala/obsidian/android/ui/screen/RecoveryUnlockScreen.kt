package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.brand.Padlock
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.RecoveryKeyField
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.android.vault.RECOVERY_KEY_LENGTH

@Composable
fun RecoveryUnlockScreen(
    state: VaultUiState,
    onRecoveryKey: (String) -> Unit,
    onUnlock: () -> Unit,
    onUseMasterPassword: () -> Unit,
) = Column(
    modifier = Modifier
        .fillMaxSize()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = Space.large, vertical = Space.large),
    verticalArrangement = Arrangement.spacedBy(Space.roomy, Alignment.CenterVertically),
) {
    val error = state.error.takeIf { state.errorField == Field.RECOVERY_KEY }
    Padlock(Space.huge)
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Unlock with your Recovery Key")
        Label(
            value = "Enter the Recovery Key you saved when you created this vault.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    RecoveryKeyField(
        value = state.recoveryKey,
        onValue = onRecoveryKey,
        onSubmit = onUnlock,
        error = error,
        readOnly = state.busy,
    )
    Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
        PrimaryButton(
            value = if (state.busy) "Unlocking" else "Unlock",
            onClick = onUnlock,
            modifier = Modifier.fillMaxWidth(),
            enabled = !state.busy && state.recoveryKey.length == RECOVERY_KEY_LENGTH,
            busy = state.busy,
        )
        QuietButton(
            value = "Use master password",
            onClick = onUseMasterPassword,
            modifier = Modifier.fillMaxWidth(),
            enabled = !state.busy,
        )
    }
}
