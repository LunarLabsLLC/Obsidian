package gg.scala.obsidian.android.ui.screen

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.signin.AccountKit
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.component.breakingAfterHyphens
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.android.vault.recoveryKeyCharacters

@Composable
fun RecoveryKeyScreen(
    recoveryKey: String,
    onCopy: () -> Unit,
    onSaved: () -> Unit,
    busy: Boolean = false,
    kit: AccountKit? = null,
) {
    var checking by remember(recoveryKey) { mutableStateOf(false) }
    BackHandler(enabled = checking) { if (!busy) checking = false }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(remember(checking) { ScrollState(0) })
            .padding(horizontal = Space.large, vertical = Space.large),
        verticalArrangement = Arrangement.spacedBy(Space.roomy),
    ) {
        if (checking) {
            CheckRecoveryKey(
                expected = recoveryKeyCharacters(recoveryKey).takeLast(4),
                busy = busy,
                onSaved = onSaved,
                onShow = { checking = false },
            )
        } else {
            ShowRecoveryKey(recoveryKey, kit, onCopy, onContinue = { checking = true })
        }
    }
}

@Composable
private fun ShowRecoveryKey(
    recoveryKey: String,
    kit: AccountKit?,
    onCopy: () -> Unit,
    onContinue: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading(if (kit == null) "Save your Recovery Key" else "Save your recovery kit")
        Label(
            value = "Write it down or store it somewhere only you can reach. Obsidian shows " +
                "it each time you unlock until you confirm you saved it, and not again " +
                "after that.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    if (kit == null) {
        KitValue(breakingAfterHyphens(recoveryKey))
    } else {
        KitValue(kit.accountId, "Account ID")
        KitValue(breakingAfterHyphens(kit.secretKey), "Secret Key")
        KitValue(breakingAfterHyphens(recoveryKey), "Recovery Key")
    }
    Banner(
        icon = R.drawable.ic_status_info,
        value = "The Recovery Key alone opens this vault. It is how you get back in if you forget " +
            "your master password.",
    )
    if (kit == null) Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
        SecondaryButton(
            value = "Copy Recovery Key",
            onClick = onCopy,
            modifier = Modifier.fillMaxWidth(),
            icon = R.drawable.ic_action_copy,
        )
        Label(
            value = "Obsidian clears the copy after " +
                "${SensitiveClipboard.CLEAR_AFTER_SECONDS} seconds while it runs.",
            style = text.bodySmall,
            color = colors.textSecondary,
        )
    }
    PrimaryButton(
        value = "I saved it, continue",
        onClick = onContinue,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun KitValue(value: String, label: String? = null) = Column(
    modifier = Modifier.semantics(mergeDescendants = true) {},
    verticalArrangement = Arrangement.spacedBy(Space.small),
) {
    if (label != null) Label(label, style = text.fieldLabel, color = colors.textSecondary)
    Label(
        value = value,
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(Radius.medium))
            .background(colors.bgInset)
            .border(1.dp, colors.borderDefault, RoundedCornerShape(Radius.medium))
            .padding(Space.snug),
        style = text.secret,
    )
}

@Composable
private fun CheckRecoveryKey(
    expected: String,
    busy: Boolean,
    onSaved: () -> Unit,
    onShow: () -> Unit,
) {
    var draft by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val confirm: () -> Unit = {
        if (!busy && draft.length == 4) {
            if (draft == expected) {
                draft = ""
                onSaved()
            } else {
                error = "That does not match your Recovery Key. Check the last group in the copy you saved."
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Check your Recovery Key")
        Label(
            value = "Open the copy you saved and enter the last four characters. This confirms the copy is readable.",
            style = text.body,
            color = colors.textSecondary,
        )
    }
    FormField(label = "Last four characters of the Recovery Key", error = error) { label ->
        TextInput(
            value = draft,
            onValue = { typed ->
                val normalized = recoveryKeyCharacters(typed)
                if (normalized.length <= 4) draft = normalized
                error = null
            },
            label = label,
            secret = true,
            revealed = true,
            error = error,
            readOnly = busy,
            imeAction = ImeAction.Done,
            onSubmit = confirm,
        )
    }
    Column(verticalArrangement = Arrangement.spacedBy(Space.small)) {
        PrimaryButton(
            value = "Confirm",
            onClick = confirm,
            modifier = Modifier.fillMaxWidth(),
            enabled = !busy && draft.length == 4,
        )
        QuietButton(
            value = "Show the key again",
            onClick = onShow,
            modifier = Modifier.fillMaxWidth(),
            enabled = !busy,
        )
    }
}
