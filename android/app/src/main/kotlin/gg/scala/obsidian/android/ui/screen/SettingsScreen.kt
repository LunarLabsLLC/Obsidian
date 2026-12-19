package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.SectionHead
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.android.vault.SensitiveClipboard

@Composable
fun SettingsScreen(
    state: VaultUiState,
    onBack: (() -> Unit)?,
    onChangeDeviceUnlock: () -> Unit,
) = Column(modifier = Modifier.fillMaxSize()) {
    TopBar(title = "Settings", back = state.itemsBackLabel, onBack = onBack)
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.medium),
    ) {
        SectionHead("Unlock")
        DeviceUnlockSwitch(
            state = state,
            checked = state.protection != null,
            onChange = { onChangeDeviceUnlock() },
            enabled = state.screenLockReady || state.protection != null,
        )
        SectionHead("Clipboard")
        Label(
            value = "While Obsidian is running, it tries to clear text copied from the app after " +
                "${SensitiveClipboard.CLEAR_AFTER_SECONDS} seconds.",
            style = text.bodySmall,
            color = colors.textSecondary,
        )
    }
}
