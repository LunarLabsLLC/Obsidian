package gg.scala.obsidian.android.ui.screen.signin

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.theme.Space

@Composable
fun LogInScreen(
    state: VaultUiState,
    actions: SignInActions,
    onPassword: (String) -> Unit,
    onToggleReveal: () -> Unit,
) {
    val signIn = state.signIn
    SignInPage(
        title = if (signIn.hosted) "Open your vault" else "Log in",
        subtitle = signIn.serverName,
        back = "Cancel",
        onBack = actions.cancel,
        actionGap = if (signIn.hosted || (state.error != null && state.errorField == null)) {
            Space.large
        } else {
            Space.small + Space.hair
        },
        action = {
            PrimaryButton(
                value = when {
                    signIn.retry -> "Try again"
                    signIn.hosted -> "Open vault"
                    else -> "Log in"
                },
                onClick = actions.logIn,
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.busy && state.readyToLogIn,
                busy = state.busy,
            )
        },
    ) {
        Passage(
            value = if (signIn.hosted) {
                "Your Secret Key is in your recovery kit. You enter it once on each new device."
            } else {
                sentences(
                    "Your Account ID and Secret Key are in your recovery kit.",
                    "You enter them once on each new device.",
                )
            },
            modifier = Modifier.padding(top = Space.small),
        )
        if (!signIn.hosted) {
            Entry(
                state = state,
                field = Field.ACCOUNT_ID,
                label = "Account ID",
                value = signIn.accountId,
                onValue = actions.accountId,
            )
        }
        Entry(
            state = state,
            field = Field.SECRET_KEY,
            label = "Secret Key",
            value = signIn.secretKey,
            onValue = actions.secretKey,
            revealed = signIn.secretKeyShown,
            onToggleReveal = actions.toggleSecretKey,
        )
        Entry(
            state = state,
            field = Field.PASSWORD,
            label = "Master password",
            value = state.password,
            onValue = onPassword,
            revealed = state.revealPassword,
            onToggleReveal = onToggleReveal,
            onSubmit = { if (state.readyToLogIn && !state.busy) actions.logIn() },
        )
        QuietButton(
            value = "Scan your recovery kit",
            onClick = actions.scanKit,
            modifier = Modifier.align(Alignment.CenterHorizontally).padding(top = Space.passage),
            enabled = !state.busy,
            strong = true,
        )
        state.error?.takeIf { state.errorField == null }?.let {
            FailureNotice(it, Modifier.padding(top = Space.small))
        }
        if (signIn.hosted) VaultPasswordNotice(Modifier.padding(top = Space.small))
    }
}

@Composable
private fun ColumnScope.Entry(
    state: VaultUiState,
    field: Field,
    label: String,
    value: String,
    onValue: (String) -> Unit,
    revealed: Boolean = false,
    onToggleReveal: (() -> Unit)? = null,
    onSubmit: (() -> Unit)? = null,
) {
    val error = state.error.takeIf { state.errorField == field }
    FormField(label = label, modifier = Modifier.padding(top = Space.medium), error = error, showLabel = largeText()) { name ->
        TextInput(
            value = value,
            onValue = onValue,
            label = name,
            placeholder = name,
            secret = onToggleReveal != null,
            revealed = revealed,
            error = error,
            readOnly = state.busy,
            keyboard = KeyboardType.Ascii,
            imeAction = if (onSubmit == null) ImeAction.Next else ImeAction.Go,
            onSubmit = onSubmit,
            trailing = onToggleReveal?.let { toggle ->
                {
                    RevealToggle(
                        revealed = revealed,
                        noun = label.replaceFirstChar(Char::lowercase).takeUnless { field == Field.SECRET_KEY } ?: label,
                        onToggle = toggle,
                        revealIcon = R.drawable.ic_action_reveal,
                        concealIcon = R.drawable.ic_action_conceal,
                    )
                }
            },
        )
    }
}
