package gg.scala.obsidian.android.ui.screen.devices

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.devices.DevicesState
import gg.scala.obsidian.android.devices.DevicesStep
import gg.scala.obsidian.android.devices.details
import gg.scala.obsidian.android.devices.idText
import gg.scala.obsidian.android.devices.shownName
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RowStatus
import gg.scala.obsidian.android.ui.screen.SettingsPage
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.DeviceView

private const val STACKED_FROM = 1.5f
internal val nameLine = 22.sp
private val dialogWidth = 320.dp

@Composable
fun DevicesScreen(
    state: VaultUiState,
    shown: DevicesState,
    actions: DevicesActions,
    onPassword: (String) -> Unit,
    onToggleReveal: () -> Unit,
) {
    val password = @Composable { hint: String?, onSubmit: () -> Unit ->
        MasterPasswordField(state, hint, onPassword, onToggleReveal, onSubmit)
    }
    when (shown.step) {
        DevicesStep.LIST -> DeviceList(state, shown, actions, password)
        DevicesStep.REMOVE -> RemoveDeviceScreen(state, shown, actions, password)
        DevicesStep.KIT -> NewRecoveryKitScreen(state, shown, actions)
        DevicesStep.CHECK_KIT -> CheckNewRecoveryKitScreen(state, shown, actions, password)
        DevicesStep.KEY_REPLACED -> RecoveryKeyReplacedScreen(state, shown, actions, password)
        DevicesStep.ALREADY_REMOVED, DevicesStep.NOT_REMOVED, DevicesStep.REMOVED_WITH_OLD_PASSWORD ->
            RemovalOutcomeScreen(state, shown, actions)
    }
}

@Composable
private fun DeviceList(
    state: VaultUiState,
    shown: DevicesState,
    actions: DevicesActions,
    password: @Composable (String?, () -> Unit) -> Unit,
) {
    val warned = shown.signInReplaced != null
    val hint = when {
        shown.namesUnclear -> "Not sure which is which? Open this page on a device and compare the ID."
        shown.active.singleOrNull()?.thisDevice == true ->
            "This is your only device. If you lose it, you need your recovery kit to open your account."
        else -> null
    }
    val asksForPassword = shown.active.isNotEmpty() && !shown.knowsThisDevice
    var ending by rememberSaveable { mutableStateOf(false) }
    val bannered = shown.kitPending || warned || state.failure != null
    SettingsPage(
        title = if (warned) "Check your devices" else "Devices",
        back = "Settings",
        onBack = actions.leave,
        note = hint.takeUnless { bannered },
        noteGap = Space.snug,
        action = when {
            shown.kitPending -> {
                { ListButton("Save recovery kit", actions.showNewKit, R.drawable.ic_action_download, !state.busy, state.busy) }
            }
            asksForPassword -> {
                { ListButton("Confirm", actions.recogniseDevice, R.drawable.ic_action_confirm, state.canSubmitPassword, state.busy) }
            }
            warned -> {
                { ListButton("I know all these devices", { ending = true }, R.drawable.ic_action_confirm, !state.busy) }
            }
            else -> null
        },
    ) {
        if (bannered) {
            Column(Modifier.padding(bottom = Space.medium), verticalArrangement = Arrangement.spacedBy(Space.snug)) {
                Failure(state)
                if (shown.kitPending) {
                    Warning("Your new recovery kit is not saved yet. Your old Recovery Key no longer opens your account.")
                }
                if (warned) {
                    Warning(
                        "Someone may have replaced the sign-in data on the server. " +
                            "Remove every device you do not know or no longer have.",
                    )
                }
            }
            if (hint != null) {
                Label(hint, Modifier.padding(bottom = Space.large), text.support, colors.textSecondary)
            }
        }
        shown.active.forEachIndexed { index, device ->
            DeviceRow(shown, device, first = index == 0, enabled = !state.busy) { actions.askToRemove(device) }
        }
        if (asksForPassword) Box(Modifier.padding(top = Space.medium)) { password(null, actions.recogniseDevice) }
        if (warned) {
            Column(Modifier.padding(top = Space.medium), verticalArrangement = Arrangement.spacedBy(Space.snug)) {
                shown.devices.filter { it.deviceId in shown.signInReplaced.removed }.forEach {
                    Note(
                        "The sign-in data names ${it.shownName}, which is already removed. " +
                            "If you still use it, log in on it again.",
                    )
                }
                if (shown.keyReplaced) {
                    Note(
                        "Your Recovery Key was replaced too. You get a new one when you remove a device, " +
                            "or in the next step.",
                    )
                }
            }
        }
    }
    if (ending && warned) {
        EndWarningGuard(
            onBack = { ending = false },
            onEnd = {
                ending = false
                actions.endWarning()
            },
        )
    }
}

@Composable
private fun DeviceRow(
    shown: DevicesState,
    device: DeviceView,
    first: Boolean,
    enabled: Boolean,
    onRemove: () -> Unit,
) {
    val stacked = LocalDensity.current.fontScale >= STACKED_FROM
    val unfinished = device.deviceId == shown.unfinished
    val status = when {
        unfinished -> "Removal not finished"
        device.deviceId in shown.signInReplaced?.devices.orEmpty() -> "Look at this one first"
        else -> null
    }
    val details = @Composable { modifier: Modifier ->
        Column(
            modifier = modifier.semantics(mergeDescendants = true) {},
            verticalArrangement = Arrangement.spacedBy(Space.tiny),
        ) {
            Label(device.shownName, style = text.navRow.copy(lineHeight = nameLine))
            val parts = shown.details(device)
            (if (stacked) parts else listOf(parts.joinToString(" · "))).filter(String::isNotEmpty).forEach {
                Label(it, style = text.support, color = colors.textSecondary)
            }
            if (status != null) {
                RowStatus(status, R.drawable.ic_status_warning, colors.statusWarningFg, style = text.fieldLabel)
            }
        }
    }
    val action = @Composable { inset: Boolean ->
        if (shown.knowsThisDevice && !device.thisDevice) {
            val label = if (unfinished) "Try again" else "Remove"
            val named = "$label ${device.shownName}"
            TextAction(
                value = label,
                onClick = onRemove,
                tint = if (unfinished) colors.textLink else colors.statusDangerFg,
                enabled = enabled,
                description = if (shown.showsId(device)) "$named, ${device.idText}" else named,
                modifier = Modifier.padding(start = if (inset) Space.medium else Space.none),
            )
        }
    }
    if (!first) Divider()
    if (stacked) {
        Column(Modifier.fillMaxWidth().padding(top = if (first) Space.none else Space.snug, bottom = Space.tiny)) {
            details(Modifier.padding(bottom = Space.snug - Space.tiny))
            action(false)
        }
    } else {
        Row(
            modifier = Modifier.fillMaxWidth().padding(top = if (first) Space.none else Space.snug, bottom = Space.snug),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            details(Modifier.weight(1f))
            action(true)
        }
    }
}

@Composable
private fun ListButton(
    value: String,
    onClick: () -> Unit,
    icon: Int,
    enabled: Boolean,
    busy: Boolean = false,
) = PrimaryButton(
    value = value,
    onClick = onClick,
    modifier = Modifier.fillMaxWidth(),
    enabled = enabled,
    busy = busy,
    icon = icon,
)

@Composable
private fun TextAction(
    value: String,
    onClick: () -> Unit,
    tint: Color,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    description: String = value,
) = Box(
    modifier = modifier
        .heightIn(min = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
        .semantics { contentDescription = description },
    contentAlignment = Alignment.Center,
) {
    Label(
        value = value,
        modifier = Modifier.clearAndSetSemantics {},
        style = text.title,
        color = if (enabled) tint else colors.textDisabled,
    )
}

@Composable
private fun EndWarningGuard(onBack: () -> Unit, onEnd: () -> Unit) = Dialog(onDismissRequest = onBack) {
    Column(
        modifier = Modifier
            .widthIn(max = dialogWidth)
            .clip(RoundedCornerShape(Radius.key))
            .background(colors.bgOverlay)
            .border(1.dp, colors.borderDefault, RoundedCornerShape(Radius.key))
            .padding(start = Space.large, top = Space.large, end = Space.large, bottom = Space.snug),
        verticalArrangement = Arrangement.spacedBy(Space.small),
    ) {
        Heading("End this warning?", style = text.title)
        Label("Only end it if you know every device in the list.", style = text.support, color = colors.textSecondary)
        FlowRow(
            modifier = Modifier.fillMaxWidth().padding(top = Space.tiny),
            horizontalArrangement = Arrangement.spacedBy(Space.xlarge, Alignment.End),
        ) {
            TextAction("Go back", onBack, colors.textLink)
            TextAction("End warning", onEnd, colors.statusDangerFg)
        }
    }
}

internal val VaultUiState.failure: String?
    get() = error.takeIf { errorField == null }

internal val VaultUiState.canSubmitPassword: Boolean
    get() = !busy && password.isNotEmpty()

@Composable
internal fun Failure(state: VaultUiState) {
    state.failure?.let { Banner(R.drawable.ic_status_danger, it, error = true, announce = true) }
}

@Composable
internal fun Warning(value: String) = Banner(R.drawable.ic_status_warning, value, warning = true)

@Composable
internal fun Note(value: String) = Banner(R.drawable.ic_status_info, value)
