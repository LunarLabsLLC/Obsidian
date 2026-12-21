package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.semantics.Role
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.backup.RESTORE_LINKED
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.SectionHead
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.android.vault.SensitiveClipboard

@Composable
fun SettingsScreen(
    state: VaultUiState,
    onBack: (() -> Unit)?,
    onChangeDeviceUnlock: () -> Unit,
    onBackup: () -> Unit,
    onRestore: () -> Unit,
    returnedFrom: Route? = null,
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
        SectionHead("Backup")
        BackupRow(
            title = "Encrypted backup",
            detail = BACKUP_SUMMARY,
            action = "Save",
            returning = returnedFrom == Route.BACKUP,
            onClick = onBackup,
        )
        BackupRow(
            title = "Open an encrypted backup",
            detail = if (state.restoreOffered == false) RESTORE_LINKED else RESTORE_SUMMARY,
            action = "Open",
            returning = returnedFrom == Route.RESTORE,
            onClick = onRestore,
            enabled = state.restoreOffered == true,
        )
    }
}

@Composable
private fun BackupRow(
    title: String,
    detail: String,
    action: String,
    returning: Boolean,
    onClick: () -> Unit,
    enabled: Boolean = true,
) {
    val focus = remember { FocusRequester() }
    LaunchedEffect(returning, enabled) { if (returning && enabled) focus.requestFocus() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = Sizes.touchTarget)
            .focusRequester(focus)
            .focusProperties { if (returning && enabled) canFocus = true }
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(vertical = Space.small),
        horizontalArrangement = Arrangement.spacedBy(Space.medium),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(Space.tiny),
        ) {
            Label(title, style = text.bodyLarge, color = if (enabled) colors.textPrimary else colors.textDisabled)
            Label(detail, style = text.bodySmall, color = colors.textSecondary)
        }
        Label(action, style = text.quietAction, color = if (enabled) colors.textLink else colors.textDisabled)
    }
}
