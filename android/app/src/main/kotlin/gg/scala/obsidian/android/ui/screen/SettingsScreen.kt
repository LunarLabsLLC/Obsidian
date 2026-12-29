package gg.scala.obsidian.android.ui.screen

import androidx.annotation.DrawableRes
import androidx.activity.compose.BackHandler
import gg.scala.obsidian.android.R
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import gg.scala.obsidian.android.Route
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.backup.RESTORE_LINKED
import gg.scala.obsidian.android.ui.component.AccountRow
import gg.scala.obsidian.android.ui.component.Divider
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
    onBack: () -> Unit,
    onSecurity: () -> Unit,
    onLock: () -> Unit,
    onChangeDeviceUnlock: () -> Unit,
    onBackup: () -> Unit,
    onRestore: () -> Unit,
    onName: () -> Unit,
    onDevices: () -> Unit = {},
    returnedFrom: Route? = null,
    onSync: () -> Unit,
    maintenanceToAnnounce: Long?,
    onMaintenanceShown: (Long) -> Unit,
) {
    var choosingAppearance by rememberSaveable { mutableStateOf(false) }
    if (choosingAppearance) {
        BackHandler { choosingAppearance = false }
        AppearanceScreen(onBack = { choosingAppearance = false })
        return
    }
    SettingsPage(
        title = "Settings",
        back = state.itemsBackLabel,
        onBack = onBack,
        note = "This vault is on this device only.".takeIf { state.restoreOffered == true },
    ) {
        state.accountName?.let { AccountRow(it) }
        SettingsRow(
            icon = R.drawable.ic_item_identity,
            title = "Name",
            detail = state.accountName,
            returning = returnedFrom == Route.NAME,
            onClick = onName,
            divided = false,
        )
        NavRow(R.drawable.ic_theme_system, "Appearance", { choosingAppearance = true }, divided = true)
        NavRow(R.drawable.ic_nav_security, "Security check", onSecurity, divided = true)
        Divider()
        DeviceUnlockSwitch(
            state = state,
            checked = state.protection != null,
            onChange = { onChangeDeviceUnlock() },
            enabled = state.screenLockReady || state.protection != null,
            label = if (state.biometricStrong || !state.screenLockReady) "Biometric unlock" else deviceUnlockLabel(false),
            icon = R.drawable.ic_state_biometric,
        )
        if (state.devicesOffered) {
            SettingsRow(
                icon = R.drawable.ic_finding_devices,
                title = "Devices",
                detail = null,
                returning = returnedFrom == Route.DEVICES,
                onClick = onDevices,
            )
        }
        SettingsRow(
            icon = R.drawable.ic_nav_backup,
            title = "Encrypted backup",
            detail = BACKUP_SUMMARY,
            returning = returnedFrom == Route.BACKUP,
            onClick = onBackup,
        )
        SettingsRow(
            icon = R.drawable.ic_action_restore,
            title = "Open an encrypted backup",
            detail = if (state.restoreOffered == false) RESTORE_LINKED else RESTORE_SUMMARY,
            returning = returnedFrom == Route.RESTORE,
            onClick = onRestore,
            enabled = state.restoreOffered == true,
        )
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
        SectionHead("Clipboard")
        Label(
            value = "While Obsidian is running, it tries to clear text copied from the app after " +
                "${SensitiveClipboard.CLEAR_AFTER_SECONDS} seconds.",
            style = text.bodySmall,
            color = colors.textSecondary,
        )
    }
}

@Composable
internal fun SettingsPage(
    title: String,
    back: String,
    onBack: () -> Unit,
    note: String? = null,
    noteGap: Dp = Space.hair,
    action: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) = Column(modifier = Modifier.fillMaxSize().semantics { paneTitle = title }) {
    val pinned = !wideWindow()
    TopBar(back = back, onBack = onBack)
    Column(
        modifier = Modifier
            .align(Alignment.CenterHorizontally)
            .widthIn(max = Sizes.detailPane + Space.large * 2)
            .weight(1f)
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = Space.large, vertical = Space.roomy),
    ) {
        Heading(title, style = text.pageTitle)
        if (note != null) {
            Label(note, Modifier.padding(top = noteGap), text.support, colors.textSecondary)
        }
        Spacer(Modifier.height(Space.large))
        content()
        if (action != null && !pinned) {
            Box(Modifier.padding(top = Space.large).widthIn(max = Sizes.formPane)) { action() }
        }
    }
    if (action != null && pinned) ActionBar { action() }
}

@Composable
private fun AppearanceScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    var chosen by remember { mutableStateOf(context.appearance) }
    SettingsPage(title = "Appearance", back = "Settings", onBack = onBack) {
        Column(Modifier.selectableGroup()) {
            Appearance.entries.forEach { appearance ->
                NavRow(
                    icon = appearance.icon,
                    label = appearance.label,
                    onClick = {
                        chosen = appearance
                        context.appearance = appearance
                    },
                    divided = appearance.ordinal > 0,
                    selected = appearance == chosen,
                )
            }
        }
    }
}

@Composable
private fun SettingsRow(
    @DrawableRes icon: Int,
    title: String,
    detail: String?,
    returning: Boolean,
    onClick: () -> Unit,
    enabled: Boolean = true,
    divided: Boolean = true,
) {
    val focus = remember { FocusRequester() }
    LaunchedEffect(returning, enabled) { if (returning && enabled) focus.requestFocus() }
    NavRow(
        icon = icon,
        label = title,
        onClick = onClick,
        divided = divided,
        modifier = Modifier
            .focusRequester(focus)
            .focusProperties { if (returning && enabled) canFocus = true },
        detail = detail,
        enabled = enabled,
        opens = true,
    )
}
