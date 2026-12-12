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
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.RecoveryKeyGroups
import gg.scala.obsidian.android.ui.component.TextInput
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
    val typed = state.recoveryKey.length
    val ready = !state.busy && typed == RECOVERY_KEY_LENGTH
    val error = state.error.takeIf { state.errorField == Field.RECOVERY_KEY }
    Glyph(R.drawable.ic_mark, null, size = Space.huge, tint = colors.textPrimary)
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Unlock with your Recovery Key")
        Label(
            value = "Enter the Recovery Key you saved when you created this vault.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    FormField(
        label = "Recovery Key",
        hint = "56 characters in 14 groups. Hyphens are added for you, and O is read as zero.",
        error = error,
        count = { Count(typed) },
    ) { label ->
        TextInput(
            value = state.recoveryKey,
            onValue = onRecoveryKey,
            label = label,
            placeholder = "14 groups of 4 characters",
            secret = true,
            revealed = true,
            error = error,
            singleLine = false,
            minLines = 3,
            readOnly = state.busy,
            transformation = RecoveryKeyGroups,
            imeAction = ImeAction.Go,
            onSubmit = { if (ready) onUnlock() },
        )
    }
    Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
        PrimaryButton(
            value = if (state.busy) "Unlocking" else "Unlock",
            onClick = onUnlock,
            modifier = Modifier.fillMaxWidth(),
            enabled = ready,
        )
        QuietButton(
            value = "Use master password",
            onClick = onUseMasterPassword,
            modifier = Modifier.fillMaxWidth(),
            enabled = !state.busy,
        )
    }
}

@Composable
private fun Count(typed: Int) = Label(
    value = "$typed / $RECOVERY_KEY_LENGTH",
    modifier = Modifier.semantics {
        contentDescription = "$typed of $RECOVERY_KEY_LENGTH characters"
        if (typed == RECOVERY_KEY_LENGTH) liveRegion = LiveRegionMode.Polite
    },
    style = text.bodySmall.copy(fontFeatureSettings = "tnum"),
    color = colors.textSecondary,
)
