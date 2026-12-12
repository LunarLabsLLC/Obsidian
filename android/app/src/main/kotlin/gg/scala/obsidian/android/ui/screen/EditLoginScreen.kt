package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space

@Composable
fun EditLoginScreen(
    draft: LoginDraft,
    error: String?,
    busy: Boolean,
    onChange: ((LoginDraft) -> LoginDraft) -> Unit,
    onCancel: () -> Unit,
    onSave: () -> Unit,
) = Column(modifier = Modifier.fillMaxSize()) {
    TopBar(
        title = if (draft.isNew) "New login" else "Edit login",
        back = "Cancel",
        onBack = onCancel,
    )
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.medium, vertical = Space.small),
        verticalArrangement = Arrangement.spacedBy(Space.medium),
    ) {
        FormField(label = "Title", error = error) {
            TextInput(
                value = draft.title,
                onValue = { value -> onChange { it.copy(title = value) } },
                placeholder = "Example Mail",
                invalid = error != null,
            )
        }
        FormField(label = "Username") {
            TextInput(
                value = draft.username,
                onValue = { value -> onChange { it.copy(username = value) } },
                placeholder = "you@example.com",
                keyboard = KeyboardType.Email,
            )
        }
        FormField(
            label = "Password",
            hint = if (draft.keepPassword && draft.password.isEmpty()) {
                "Leave this empty to keep the saved password."
            } else {
                null
            },
        ) {
            TextInput(
                value = draft.password,
                onValue = { value -> onChange { it.copy(password = value) } },
                secret = true,
                revealed = draft.revealPassword,
                trailing = {
                    RevealToggle(
                        revealed = draft.revealPassword,
                        noun = "password",
                        onToggle = { onChange { it.copy(revealPassword = !it.revealPassword) } },
                        revealIcon = R.drawable.ic_action_reveal,
                        concealIcon = R.drawable.ic_action_conceal,
                    )
                },
            )
        }
        FormField(label = "Website") {
            TextInput(
                value = draft.website,
                onValue = { value -> onChange { it.copy(website = value) } },
                placeholder = "https://example.com",
                keyboard = KeyboardType.Uri,
            )
        }
        FormField(label = "Note") {
            TextInput(
                value = draft.note,
                onValue = { value -> onChange { it.copy(note = value) } },
                singleLine = false,
                imeAction = ImeAction.Default,
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth().padding(bottom = Space.large),
            horizontalArrangement = Arrangement.spacedBy(Space.small),
        ) {
            SecondaryButton(
                value = "Cancel",
                onClick = onCancel,
                modifier = Modifier.weight(1f),
            )
            PrimaryButton(
                value = if (busy) "Saving" else "Save",
                onClick = onSave,
                modifier = Modifier.weight(1f),
                enabled = !busy,
            )
        }
    }
}
