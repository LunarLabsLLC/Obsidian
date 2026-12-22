package gg.scala.obsidian.android.ui.screen

import gg.scala.obsidian.android.R
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import gg.scala.obsidian.android.Route
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.backup.RESTORE_LINKED
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.NavRow
import gg.scala.obsidian.android.ui.component.QuietButton
import gg.scala.obsidian.android.ui.component.SectionHead
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Appearance
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.appearance
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.android.vault.SensitiveClipboard
import gg.scala.obsidian.ffi.SyncNowOutcome

@Composable
fun SettingsScreen(
    state: VaultUiState,
    wide: Boolean,
    onBack: () -> Unit,
    onSecurity: () -> Unit,
    onLock: () -> Unit,
    onChangeDeviceUnlock: () -> Unit,
    onBackup: () -> Unit,
    onRestore: () -> Unit,
    returnedFrom: Route? = null,
    onSync: () -> Unit,
    maintenanceToAnnounce: Long?,
    onMaintenanceShown: (Long) -> Unit,
) = Column(modifier = Modifier.fillMaxSize()) {
    TopBar(back = state.itemsBackLabel, onBack = onBack)
    Column(
        modifier = Modifier
            .align(Alignment.CenterHorizontally)
            .widthIn(max = Sizes.detailPane + Space.large * 2)
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.large, vertical = Space.roomy),
    ) {
        Heading("Settings", style = text.pageTitle)
        if (state.restoreOffered == true) {
            Label(
                value = "This vault is on this device only.",
                modifier = Modifier.padding(top = Space.hair),
                style = text.support,
                color = colors.textSecondary,
            )
        }
        AppearanceRow()
        if (wide) NavRow(R.drawable.ic_nav_security, "Security check", onSecurity, divided = true)
        NavRow(R.drawable.ic_action_lock, "Lock vault", onLock, divided = true)
        if (state.syncLinked) {
            val entry = state.maintenanceEntry
            val announce = remember(entry) { entry != null && entry == maintenanceToAnnounce }
            if (announce && entry != null) {
                LaunchedEffect(entry) { onMaintenanceShown(entry) }
            }
            FlowRow(
                modifier = Modifier.fillMaxWidth().padding(top = Space.medium),
                horizontalArrangement = Arrangement.SpaceBetween,
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
                    Label("Sync", style = text.label)
                    Label(
                        value = when (state.syncOutcome) {
                            SyncNowOutcome.Synced -> "Synced"
                            is SyncNowOutcome.Maintenance -> "Maintenance"
                            null -> "Not synced"
                        },
                        modifier = if (announce) Modifier.clearAndSetSemantics {
                            contentDescription = "$MAINTENANCE_TITLE. $MAINTENANCE_DETAIL"
                            liveRegion = LiveRegionMode.Polite
                        } else Modifier,
                        style = text.support,
                        color = colors.textSecondary,
                    )
                }
                QuietButton(
                    value = if (state.syncing) "Syncing…" else "Sync now",
                    onClick = onSync,
                    enabled = !state.syncing,
                )
            }
        }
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
        if (!wide) NavRow(R.drawable.ic_nav_security, "Security check", onSecurity, divided = true)
    }
}

@Composable
private fun AppearanceRow() {
    val context = LocalContext.current
    var chosen by remember { mutableStateOf(context.appearance) }
    var open by remember { mutableStateOf(false) }
    NavRow(R.drawable.ic_theme_system, "Appearance", { open = true })
    if (!open) return
    ChoiceSheet("Appearance", { open = false }) {
        items(Appearance.entries) { appearance ->
            Choice(appearance.label, appearance.icon, appearance == chosen) {
                open = false
                chosen = appearance
                context.appearance = appearance
            }
        }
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
