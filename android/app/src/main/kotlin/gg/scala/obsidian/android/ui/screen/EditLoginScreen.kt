package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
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
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space

@Composable
fun EditLoginScreen(
    draft: LoginDraft,
    titleError: String?,
    busy: Boolean,
    onChange: ((LoginDraft) -> LoginDraft) -> Unit,
    onCancel: () -> Unit,
    onSave: () -> Unit,
) = Column(modifier = Modifier.fillMaxSize()) {
    TopBar(
        title = if (draft.isNew) "New login" else "Edit login",
        back = "Cancel",
        onBack = onCancel,
    ) {
        PrimaryButton(
            value = if (busy) "Saving" else "Save",
            onClick = onSave,
            modifier = Modifier.padding(end = Space.snug),
            enabled = !busy,
        )
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.medium, vertical = Space.small),
    ) {
        Column(
            modifier = Modifier.widthIn(max = Sizes.editPane),
            verticalArrangement = Arrangement.spacedBy(Space.medium),
        ) {
            FormField(label = "Title", error = titleError) { label ->
                TextInput(
                    value = draft.title,
                    onValue = { value -> onChange { it.copy(title = value) } },
                    label = label,
                    placeholder = "Example Mail",
                    error = titleError,
                )
            }
            FormField(label = "Username") { label ->
                TextInput(
                    value = draft.username,
                    onValue = { value -> onChange { it.copy(username = value) } },
                    label = label,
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
            ) { label ->
                TextInput(
                    value = draft.password,
                    onValue = { value -> onChange { it.copy(password = value) } },
                    label = label,
                    secret = true,
                    revealed = draft.revealPassword,
                    trailing = {
                        RevealToggle(
                            revealed = draft.revealPassword,
                            noun = "password",
                            onToggle = {
                                onChange { it.copy(revealPassword = !it.revealPassword) }
                            },
                            revealIcon = R.drawable.ic_action_reveal,
                            concealIcon = R.drawable.ic_action_conceal,
                        )
                    },
                )
            }
            FormField(label = "Website") { label ->
                TextInput(
                    value = draft.website,
                    onValue = { value -> onChange { it.copy(website = value) } },
                    label = label,
                    placeholder = "https://example.com",
                    keyboard = KeyboardType.Uri,
                )
            }
            FormField(label = "Note") { label ->
                TextInput(
                    value = draft.note,
                    onValue = { value -> onChange { it.copy(note = value) } },
                    label = label,
                    singleLine = false,
                    imeAction = ImeAction.Default,
                )
            }
        }
    }
}
