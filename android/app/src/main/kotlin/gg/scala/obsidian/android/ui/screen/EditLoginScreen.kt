package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.rememberTextMeasurer
import gg.scala.obsidian.android.LoginDraft
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun EditLoginScreen(
    draft: LoginDraft,
    titleError: String?,
    busy: Boolean,
    onChange: ((LoginDraft) -> LoginDraft) -> Unit,
    onCancel: () -> Unit,
    onSave: () -> Unit,
    wide: Boolean = false,
    onGenerate: () -> Unit = {},
    restorePasswordFocus: Boolean = false,
    onPasswordFocusRestored: () -> Unit = {},
) = Column(modifier = Modifier.fillMaxSize()) {
    val passwordFocus = remember { FocusRequester() }
    val titleFocus = remember { FocusRequester() }
    val inputMode = LocalInputModeManager.current
    LaunchedEffect(restorePasswordFocus) {
        if (restorePasswordFocus) {
            passwordFocus.requestFocus()
            onPasswordFocusRestored()
        }
    }
    LaunchedEffect(draft.itemId) {
        if (draft.itemId != null && !restorePasswordFocus && inputMode.inputMode == InputMode.Keyboard) {
            titleFocus.requestFocus()
        }
    }
    val save = @Composable { modifier: Modifier ->
        PrimaryButton(
            value = when {
                busy -> "Saving"
                draft.isNew -> "Save login"
                else -> "Save changes"
            },
            onClick = onSave,
            modifier = modifier,
            enabled = !busy,
            busy = busy,
        )
    }
    TopBar(
        title = if (draft.isNew) "New login" else "Edit login",
        modifier = if (wide) Modifier.padding(horizontal = Space.large) else Modifier,
        back = "Cancel",
        onBack = onCancel,
        titleBelowActions = !wide && LocalDensity.current.fontScale >= 1.3f,
    ) {
        if (!wide) {
            val savingLabel = "Saving"
            val textMeasurer = rememberTextMeasurer()
            val saveWidth = with(LocalDensity.current) {
                val labelWidth = maxOf(
                    textMeasurer.measure("Save", style = text.title, maxLines = 1).size.width,
                    textMeasurer.measure(savingLabel, style = text.title, maxLines = 1).size.width,
                )
                (labelWidth.toDp() + Space.snug * 2).coerceAtLeast(Sizes.touchTarget)
            }
            QuietButton(
                value = if (busy) savingLabel else "Save",
                modifier = Modifier.width(saveWidth),
                onClick = onSave,
                enabled = !busy,
                emphasized = true,
            )
        }
    }
    Column(
        modifier = (if (wide) Modifier.weight(1f).fillMaxWidth() else Modifier.fillMaxSize())
            .verticalScroll(rememberScrollState())
            .padding(horizontal = if (wide) Space.large else Space.medium, vertical = Space.small),
    ) {
        Column(
            modifier = Modifier.widthIn(max = Sizes.editPane),
            verticalArrangement = Arrangement.spacedBy(Space.medium),
        ) {
            FormField(label = "Title", error = titleError) { label ->
                TextInput(
                    value = draft.title,
                    focus = titleFocus,
                    onValue = { value -> onChange { it.copy(title = value) } },
                    label = label,
                    readOnly = busy,
                    placeholder = "Example Mail",
                    error = titleError,
                )
            }
            FormField(label = "Username") { label ->
                TextInput(
                    value = draft.username,
                    onValue = { value -> onChange { it.copy(username = value) } },
                    label = label,
                    readOnly = busy,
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
                    focus = passwordFocus,
                    onValue = { value -> onChange { it.copy(password = value) } },
                    label = label,
                    readOnly = busy,
                    secret = true,
                    revealed = draft.revealPassword,
                    trailing = {
                        GlyphButton(
                            R.drawable.ic_action_generate,
                            "Generate password",
                            onGenerate,
                            enabled = !busy,
                        )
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
                    readOnly = busy,
                    placeholder = "https://example.com",
                    keyboard = KeyboardType.Uri,
                )
            }
            FormField(label = "Note") { label ->
                TextInput(
                    value = draft.note,
                    onValue = { value -> onChange { it.copy(note = value) } },
                    label = label,
                    readOnly = busy,
                    singleLine = false,
                    imeAction = ImeAction.Default,
                )
            }
        }
    }
    if (wide) {
        Divider(Modifier.padding(horizontal = Space.large))
        save(Modifier.fillMaxWidth().padding(horizontal = Space.large, vertical = Space.medium))
    }
}
