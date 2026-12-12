package gg.scala.obsidian.android.ui.screen

import androidx.compose.runtime.Composable
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.SwitchRow
import gg.scala.obsidian.ffi.ProtectionLevel

fun deviceUnlockLabel(strongBiometric: Boolean): String =
    if (strongBiometric) "Unlock with fingerprint or face" else "Unlock with screen lock"

@Composable
fun DeviceUnlockSwitch(
    state: VaultUiState,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    enabled: Boolean = true,
) = SwitchRow(
    label = deviceUnlockLabel(state.biometricStrong),
    helper = if (state.screenLockReady) {
        "Your master password still unlocks the vault. Anyone who can pass this device's " +
            "screen lock can open it too."
    } else {
        "Set a screen lock in Android settings to use this."
    },
    checked = checked,
    onChange = onChange,
    enabled = enabled,
    note = when (state.protection) {
        null -> null
        ProtectionLevel.STRONG_BOX -> "The key for this is kept in this device's StrongBox."
        else -> "The key for this is kept in this device's keystore."
    },
)
