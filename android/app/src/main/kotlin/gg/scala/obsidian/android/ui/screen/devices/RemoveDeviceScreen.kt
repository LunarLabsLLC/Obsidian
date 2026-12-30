package gg.scala.obsidian.android.ui.screen.devices

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.devices.DevicesState
import gg.scala.obsidian.android.devices.DevicesStep
import gg.scala.obsidian.android.devices.details
import gg.scala.obsidian.android.devices.shownName
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.FormField
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.RevealToggle
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.screen.EditorPage
import gg.scala.obsidian.android.ui.screen.wideWindow
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
internal fun RemoveDeviceScreen(
    state: VaultUiState,
    shown: DevicesState,
    actions: DevicesActions,
    password: @Composable (String?, () -> Unit) -> Unit,
) = DevicePage(
    title = "Remove device",
    shown = shown,
    back = "Cancel".takeUnless { state.busy },
    onBack = actions.leave,
    action = {
        PrimaryButton(
            value = when {
                state.busy -> "Removing device"
                state.failure != null -> "Try again"
                else -> "Remove device"
            },
            onClick = actions.remove,
            modifier = Modifier.fillMaxWidth(),
            enabled = state.canSubmitPassword,
            busy = state.busy,
            muted = state.busy,
            icon = R.drawable.ic_action_confirm,
        )
    },
) {
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny + Space.passage)) {
        Target(shown)
        Support("It can no longer sync. You get a new Recovery Key, and the one you have now stops opening your account.")
    }
    password("Keep Obsidian open until this is done.".takeIf { state.busy }, actions.remove)
    Banners {
        Failure(state)
        Warning("This does not erase what is already on the device. Change any password you think it exposed.")
    }
}

@Composable
internal fun RecoveryKeyReplacedScreen(
    state: VaultUiState,
    shown: DevicesState,
    actions: DevicesActions,
    password: @Composable (String?, () -> Unit) -> Unit,
) = DevicePage(
    title = "Recovery Key replaced",
    shown = shown,
    action = {
        TwoActions(
            primary = "Get a new Recovery Key",
            onPrimary = actions.replaceRecoveryKey,
            icon = R.drawable.ic_action_confirm,
            enabled = state.canSubmitPassword,
            busy = state.busy,
            secondary = "I have the newest key",
            onSecondary = actions.leave,
        )
    },
) {
    val target = shown.target
    Support(
        if (target == null) {
            "Another device replaced your Recovery Key, so the key you saved no longer opens your account."
        } else {
            "${target.shownName} is removed. Another device then replaced your Recovery Key, " +
                "so the key you saved no longer opens your account."
        },
    )
    Warning("If you do not have the newest key, or that was not you, make a new one now.")
    password("Keep Obsidian open until this is done.".takeIf { state.busy }, actions.replaceRecoveryKey)
    Failure(state)
}

@Composable
internal fun RemovalOutcomeScreen(state: VaultUiState, shown: DevicesState, actions: DevicesActions) {
    val removedNow = shown.step == DevicesStep.REMOVED_WITH_OLD_PASSWORD
    val showsKit = removedNow && shown.kitPending
    DevicePage(
        title = when {
            removedNow -> "Device removed"
            shown.step == DevicesStep.NOT_REMOVED -> "Device not removed"
            else -> "Device already removed"
        },
        shown = shown,
        action = {
            PrimaryButton(
                value = if (showsKit) "Show the new recovery kit" else "Back to devices",
                onClick = if (showsKit) actions.showNewKit else actions.leave,
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.busy,
                busy = state.busy,
            )
        },
    ) {
        Target(shown)
        Banners {
            Failure(state)
            when {
                removedNow -> Warning(
                    "The device is removed, but your master password was changed on another device. Remove it once more " +
                        "on a device where you use the new password, or new devices may be unable to log in.",
                )
                shown.step == DevicesStep.NOT_REMOVED -> Banner(
                    icon = R.drawable.ic_status_danger,
                    value = "Your master password was changed on another device, so the device was not removed. " +
                        "Remove it on a device where you use the new password.",
                    error = true,
                )
                else -> Note("It was removed earlier. There is nothing more to do here.")
            }
            if (showsKit) Note("Your Recovery Key was replaced too. Save the new one now.")
        }
    }
}

@Composable
internal fun DevicePage(
    title: String,
    shown: DevicesState,
    back: String? = null,
    onBack: () -> Unit = {},
    action: @Composable () -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) = EditorPage(
    title = title,
    back = back,
    onBack = onBack,
    wide = wideWindow(),
    form = true,
    action = action,
) {
    Column {
        Heading(title, style = text.pageTitle)
        Label(
            value = shown.server,
            modifier = Modifier.padding(top = Space.passage, bottom = Space.tiny + Space.passage),
            style = text.fieldLabel,
            color = colors.textSecondary,
        )
        Column(verticalArrangement = Arrangement.spacedBy(Space.medium), content = content)
    }
}

@Composable
internal fun Support(value: String) = Label(value, style = text.support, color = colors.textSecondary)

@Composable
private fun Banners(content: @Composable ColumnScope.() -> Unit) =
    Column(verticalArrangement = Arrangement.spacedBy(Space.snug), content = content)

@Composable
private fun Target(shown: DevicesState) {
    val device = shown.target ?: return
    Column(
        modifier = Modifier.semantics(mergeDescendants = true) {},
        verticalArrangement = Arrangement.spacedBy(Space.hair),
    ) {
        Label("Device", style = text.fieldLabel, color = colors.textSecondary)
        Label(device.shownName, style = text.title.copy(lineHeight = nameLine, lineHeightStyle = text.support.lineHeightStyle))
        Label(shown.details(device).joinToString(" · "), style = text.support, color = colors.textSecondary)
    }
}

@Composable
internal fun TwoActions(
    primary: String,
    onPrimary: () -> Unit,
    icon: Int,
    enabled: Boolean,
    busy: Boolean,
    secondary: String,
    onSecondary: () -> Unit,
) = Column(verticalArrangement = Arrangement.spacedBy(if (wideWindow()) Space.small else Space.none)) {
    PrimaryButton(
        value = primary,
        onClick = onPrimary,
        modifier = Modifier.fillMaxWidth(),
        enabled = enabled,
        busy = busy,
        icon = icon,
    )
    QuietButton(secondary, onSecondary, Modifier.fillMaxWidth(), enabled = !busy, strong = true)
}

@Composable
internal fun MasterPasswordField(
    state: VaultUiState,
    hint: String?,
    onPassword: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onSubmit: () -> Unit,
) {
    val error = state.error.takeIf { state.errorField == Field.PASSWORD }
    FormField(label = "Master password", hint = hint, error = error, announceHint = true, showLabel = false) { label ->
        TextInput(
            value = state.password,
            onValue = onPassword,
            label = label,
            placeholder = label,
            secret = true,
            revealed = state.revealPassword,
            error = error,
            readOnly = state.busy,
            imeAction = ImeAction.Go,
            onSubmit = { if (state.canSubmitPassword) onSubmit() },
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
    }
}
