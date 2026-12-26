package gg.scala.obsidian.android.ui.screen

import androidx.annotation.DrawableRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.SwitchRow
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.ProtectionLevel

internal const val DEVICE_UNLOCK_NOTE =
    "Your master password still unlocks the vault. Anyone who can pass this device's screen lock can open it too."

fun deviceUnlockLabel(strongBiometric: Boolean): String =
    if (strongBiometric) "Unlock with fingerprint or face" else "Unlock with screen lock"

@Composable
fun DeviceUnlockSwitch(
    state: VaultUiState,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    enabled: Boolean = true,
    label: String = deviceUnlockLabel(state.biometricStrong),
    @DrawableRes icon: Int? = null,
) = SwitchRow(
    label = label,
    helper = if (state.screenLockReady) {
        DEVICE_UNLOCK_NOTE
    } else {
        "Set a screen lock in Android settings to use this."
    },
    checked = checked,
    onChange = onChange,
    enabled = enabled,
    style = if (icon == null) text.bodyLarge else text.navRow,
    icon = icon,
    note = when (state.protection) {
        null -> null
        ProtectionLevel.STRONG_BOX -> "The key for this is kept in this device's StrongBox."
        else -> "The key for this is kept in this device's keystore."
    },
)

@Composable
fun DeviceUnlockOff(reason: String, onDismiss: () -> Unit, modifier: Modifier = Modifier) = Banner(
    icon = R.drawable.ic_status_info,
    value = reason,
    modifier = modifier.semantics { liveRegion = LiveRegionMode.Assertive },
    onDismiss = onDismiss,
)
