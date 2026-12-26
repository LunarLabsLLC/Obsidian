package gg.scala.obsidian.android.ui.screen.signin

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.signin.SelfHosted
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.FieldRow
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.screen.wideWindow
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun ConfirmInstanceScreen(server: SelfHosted, current: String, actions: SignInActions) = SignInPage(
    title = "Use this instance?",
    back = "Back",
    onBack = actions.backToAddress,
    actionInFlow = wideWindow() || largeText(),
    action = {
        Column {
            PrimaryButton(
                value = "Use ${server.host}",
                onClick = actions.useInstance,
                modifier = Modifier.fillMaxWidth(),
                icon = R.drawable.ic_action_confirm,
            )
            QuietButton(
                value = "Keep $current",
                onClick = actions.keepInstance,
                modifier = Modifier.fillMaxWidth(),
                strong = true,
            )
        }
    },
) {
    Passage(
        value = "It answered as an Obsidian server.\nObsidian cannot check who runs it.",
        modifier = Modifier.padding(top = Space.medium),
    )
    FieldRow(label = "Server address") {
        Label(server.url, style = text.fieldValue.copy(fontFamily = text.secret.fontFamily))
    }
    Banner(
        icon = R.drawable.ic_status_warning,
        value = "Only continue if you know who runs it.",
        modifier = Modifier.padding(top = Space.roomy),
        warning = true,
    )
    Passage(
        value = "They can see your Account ID, when you connect, your network address and how much you store. " +
            "They cannot read your vault, and your master password is not sent to them. They decide whether " +
            "the service keeps running.",
        modifier = Modifier.padding(top = Space.snug),
    )
}
