package gg.scala.obsidian.android.ui.component

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.android.vault.RECOVERY_KEY_LENGTH

@Composable
fun RecoveryKeyField(
    value: String,
    onValue: (String) -> Unit,
    onSubmit: () -> Unit,
    error: String?,
    readOnly: Boolean,
    hint: String = "56 characters in 14 groups. Hyphens are added for you, and O is read as zero.",
    focus: FocusRequester = remember { FocusRequester() },
) = FormField(
    label = "Recovery Key",
    hint = hint,
    error = error,
    count = { Count(value.length) },
) { label ->
    TextInput(
        value = value,
        onValue = onValue,
        label = label,
        placeholder = "14 groups of 4 characters",
        secret = true,
        revealed = true,
        error = error,
        singleLine = false,
        minLines = 3,
        readOnly = readOnly,
        transformation = RecoveryKeyGroups,
        focus = focus,
        imeAction = ImeAction.Go,
        onSubmit = { if (!readOnly && value.length == RECOVERY_KEY_LENGTH) onSubmit() },
    )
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
