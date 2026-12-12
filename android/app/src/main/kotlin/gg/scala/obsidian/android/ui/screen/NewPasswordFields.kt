package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.PasswordStrength

@Composable
fun NewPasswordFields(
    state: VaultUiState,
    label: String,
    repeatLabel: String,
    onPassword: (String) -> Unit,
    onRepeat: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onSubmit: () -> Unit,
) {
    FormField(
        label = label,
        hint = "At least 12 characters, rated Good or Strong. Several unrelated words work " +
            "well; digits and symbols are not required.",
        error = state.error.takeIf { state.errorField == Field.PASSWORD },
    ) { name ->
        Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
            TextInput(
                value = state.password,
                onValue = onPassword,
                label = name,
                secret = true,
                revealed = state.revealPassword,
                error = state.error.takeIf { state.errorField == Field.PASSWORD },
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
    FormField(label = repeatLabel, error = state.error.takeIf { state.errorField == Field.REPEAT }) { name ->
        TextInput(
            value = state.repeat,
            onValue = onRepeat,
            label = name,
            secret = true,
            revealed = state.revealPassword,
            error = state.error.takeIf { state.errorField == Field.REPEAT },
            imeAction = ImeAction.Go,
            onSubmit = onSubmit,
        )
    }
}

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
