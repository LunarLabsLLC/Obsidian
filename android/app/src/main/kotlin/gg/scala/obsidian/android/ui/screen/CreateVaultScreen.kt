package gg.scala.obsidian.android.ui.screen

import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.brand.Padlock
import gg.scala.obsidian.android.ui.component.BackButton
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.SwitchRow
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun CreateVaultScreen(
    state: VaultUiState,
    onPassword: (String) -> Unit,
    onRepeat: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onDeviceUnlock: (Boolean) -> Unit,
    onCreate: () -> Unit,
    onBack: () -> Unit,
) {
    if (wideWindow()) {
        WideCreate(state, onPassword, onRepeat, onToggleReveal, onDeviceUnlock, onCreate, onBack)
        return
    }
    Column(Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = Space.large, vertical = Space.roomy),
            verticalArrangement = Arrangement.spacedBy(Space.medium),
        ) {
            Padlock(CREATE_PADLOCK)
            Heading("Create your vault", style = text.pageTitle)
            Label(
                value = CREATE_NOTE,
                style = text.support,
                color = colors.textSecondary,
            )
            NewPasswordFields(
                state = state,
                label = "Master password",
                repeatLabel = "Repeat master password",
                onPassword = onPassword,
                onRepeat = onRepeat,
                onToggleReveal = onToggleReveal,
                onSubmit = onCreate,
                quiet = true,
            )
            if (state.screenLockReady) {
                SwitchRow(
                    label = deviceUnlockLabel(state.biometricStrong),
                    checked = state.deviceUnlock,
                    onChange = onDeviceUnlock,
                    enabled = !state.busy,
                )
                Label(DEVICE_UNLOCK_NOTE, style = text.support, color = colors.textSecondary)
            }
            RecoveryNotice(Modifier.padding(vertical = Space.small))
        }
        ActionBar {
            CreateButton(state, onCreate, R.drawable.ic_action_confirm)
        }
    }
}

private val CREATE_PADLOCK = 56.dp
private const val CREATE_NOTE =
    "Your vault is encrypted on this device before anything is sent to the server."

@Composable
private fun RecoveryNotice(modifier: Modifier = Modifier) = Banner(
    icon = R.drawable.ic_status_info,
    value = "Obsidian cannot reset a forgotten master password. The Recovery Key shown next " +
        "is the way back in, so save it.",
    modifier = modifier,
)

@Composable
private fun CreateButton(state: VaultUiState, onCreate: () -> Unit, @DrawableRes icon: Int) = PrimaryButton(
    value = if (state.busy) "Creating" else "Create vault",
    onClick = onCreate,
    modifier = Modifier.fillMaxWidth(),
    enabled = !state.busy && state.password.isNotEmpty() && state.repeat.isNotEmpty(),
    busy = state.busy,
    icon = icon,
)

@Composable
private fun WideCreate(
    state: VaultUiState,
    onPassword: (String) -> Unit,
    onRepeat: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onDeviceUnlock: (Boolean) -> Unit,
    onCreate: () -> Unit,
    onBack: () -> Unit,
) = Column(
    modifier = Modifier
        .fillMaxSize()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = Space.large, vertical = Space.large),
    verticalArrangement = Arrangement.spacedBy(Space.roomy),
) {
    BackButton("Back", onBack, Modifier.offset(x = -Space.tiny))
    Padlock(Space.huge)
    Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
        Heading("Create your vault")
        Label(
            value = CREATE_NOTE,
            style = text.body,
            color = colors.textSecondary,
        )
    }
    NewPasswordFields(
        state = state,
        label = "Master password",
        repeatLabel = "Repeat master password",
        onPassword = onPassword,
        onRepeat = onRepeat,
        onToggleReveal = onToggleReveal,
        onSubmit = onCreate,
    )
    if (state.screenLockReady) {
        DeviceUnlockSwitch(
            state = state,
            checked = state.deviceUnlock,
            onChange = onDeviceUnlock,
            enabled = !state.busy,
        )
    }
    RecoveryNotice()
    CreateButton(state, onCreate, R.drawable.ic_key_enter)
}
