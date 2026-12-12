package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.theme.Radius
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
    onDeviceUnlock: (Boolean) -> Unit,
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
        Heading("Create your vault")
        Label(
            value = "This vault stays on this device. Nothing is sent to a server.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    FormField(
        label = "Master password",
        hint = "At least 12 characters, rated Good or Strong. Several unrelated words work " +
            "well; digits and symbols are not required.",
        error = passwordError(state),
    ) { label ->
        Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
            TextInput(
                value = state.password,
                onValue = onPassword,
                label = label,
                secret = true,
                revealed = state.revealPassword,
                error = passwordError(state),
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
            if (state.password.isNotEmpty()) {
                StrengthMeter(state.strength)
            }
        }
    }
    FormField(label = "Repeat master password", error = repeatError(state)) { label ->
        TextInput(
            value = state.repeat,
            onValue = onRepeat,
            label = label,
            secret = true,
            revealed = state.revealPassword,
            error = repeatError(state),
            imeAction = ImeAction.Go,
            onSubmit = onCreate,
        )
    }
    if (state.screenLockReady) {
        DeviceUnlockSwitch(
            state = state,
            checked = state.deviceUnlock,
            onChange = onDeviceUnlock,
            enabled = !state.busy,
        )
    }
    Banner(
        icon = R.drawable.ic_status_info,
        value = "Your master password is never sent anywhere. If you forget it, " +
            "this version cannot open your vault.",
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

private fun passwordError(state: VaultUiState): String? =
    state.error.takeIf { state.errorField != Field.REPEAT }

private fun repeatError(state: VaultUiState): String? =
    state.error.takeIf { state.errorField == Field.REPEAT }

@Composable
private fun StrengthMeter(strength: PasswordStrength?) {
    val filled = when (strength) {
        PasswordStrength.WEAK -> 1
        PasswordStrength.FAIR -> 2
        PasswordStrength.STRONG -> 3
        PasswordStrength.VERY_STRONG -> 4
        null -> 0
    }
    val tint = if (accepted(strength)) colors.statusSuccessFg else colors.statusWarningFg
    Row(
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        horizontalArrangement = Arrangement.spacedBy(Space.small),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(Space.hair)) {
            for (segment in 1..4) {
                Box(
                    modifier = Modifier
                        .width(12.dp)
                        .height(Space.tiny)
                        .clip(RoundedCornerShape(Radius.tiny))
                        .background(if (segment <= filled) tint else colors.borderDefault),
                )
            }
        }
        Label(rating(strength), style = text.label, color = tint)
    }
}

private fun accepted(strength: PasswordStrength?): Boolean =
    strength == PasswordStrength.STRONG || strength == PasswordStrength.VERY_STRONG

private fun rating(strength: PasswordStrength?): String = when (strength) {
    PasswordStrength.WEAK -> "Weak"
    PasswordStrength.FAIR -> "Fair"
    PasswordStrength.STRONG -> "Good"
    PasswordStrength.VERY_STRONG -> "Strong"
    null -> "unrated"
}
