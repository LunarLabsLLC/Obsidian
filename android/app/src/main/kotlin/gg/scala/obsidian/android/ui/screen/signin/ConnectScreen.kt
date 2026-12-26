package gg.scala.obsidian.android.ui.screen.signin

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.signin.BrowserStep
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.theme.Space

private const val CONTINUE = "Continue with Moonstead"

@Composable
fun ConnectScreen(state: VaultUiState, onContinue: () -> Unit, onCancel: () -> Unit) {
    val signIn = state.signIn
    val waiting = signIn.step == BrowserStep.WAITING
    SignInPage(
        title = if (signIn.hosted) CONTINUE else "Create an account",
        subtitle = signIn.serverName.takeUnless { signIn.hosted },
        back = "Cancel",
        onBack = onCancel,
        action = {
            PrimaryButton(
                value = when (signIn.step) {
                    BrowserStep.READY -> if (signIn.hosted) CONTINUE else "Create an account"
                    BrowserStep.WAITING -> "Waiting for Moonstead"
                    BrowserStep.UNANSWERED -> "Try again"
                },
                onClick = onContinue,
                modifier = Modifier.fillMaxWidth(),
                enabled = !waiting && !state.busy,
                busy = state.busy && !waiting,
                icon = if (signIn.hosted) R.drawable.ic_action_open else R.drawable.ic_key_enter,
            )
        },
    ) {
        if (signIn.hosted) {
            Passage(
                value = if (waiting) {
                    "Log in to your Moonstead account in your browser.\nObsidian continues by itself when you are done."
                } else {
                    sentences(
                        "Your Moonstead account signs you in.",
                        "This opens your browser, where you log in or create one.",
                    )
                },
                modifier = Modifier.padding(top = Space.medium),
            )
        }
        state.error?.let { FailureNotice(it, Modifier.padding(top = Space.medium)) }
        if (signIn.hosted) {
            VaultPasswordNotice(Modifier.padding(top = if (state.error == null) Space.medium else Space.snug))
        }
    }
}
