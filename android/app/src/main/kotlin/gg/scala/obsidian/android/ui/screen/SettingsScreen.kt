package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.SectionHead
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space

@Composable
fun SettingsScreen(
    state: VaultUiState,
    onBack: () -> Unit,
    onChangeDeviceUnlock: () -> Unit,
) = Column(modifier = Modifier.fillMaxSize()) {
    TopBar(title = "Settings", back = "All items", onBack = onBack)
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
    }
}
