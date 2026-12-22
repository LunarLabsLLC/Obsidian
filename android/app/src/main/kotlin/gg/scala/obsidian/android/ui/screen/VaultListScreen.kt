package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.recencyOf
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.EmptyState
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.GroupHead
import gg.scala.obsidian.android.ui.component.ItemRow
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.SearchAdd
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.SyncNowOutcome
import java.time.Instant
import java.time.ZoneId
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first

private const val MAINTENANCE_ITEM = "server-maintenance"
internal const val MAINTENANCE_TITLE = "Server maintenance"
internal const val MAINTENANCE_DETAIL =
    "You can still receive updates. Changes you make stay on this device until they can sync."

internal val VaultUiState.itemsBackLabel: String
    get() = if (selectedVaultId == null) "All items" else "Items"

@Composable
fun VaultListScreen(
    state: VaultUiState,
    now: Instant,
    zone: ZoneId,
    onSelectVault: (String?) -> Unit,
    onSearch: (String) -> Unit,
    onOpen: (ItemSummary) -> Unit,
    onCopyPassword: (ItemSummary) -> Unit,
    onCopyShown: () -> Unit,
    onNewLogin: () -> Unit,
    onSettings: (() -> Unit)?,
    onSecurity: () -> Unit,
    onLock: () -> Unit,
    onDismissDeviceUnlockOff: () -> Unit,
    modifier: Modifier = Modifier,
    listState: LazyListState = rememberLazyListState(),
    maintenanceToAnnounce: Long? = state.maintenanceEntry,
    onMaintenanceShown: (Long) -> Unit = {},
) = Column(modifier = modifier.fillMaxSize().background(colors.bgSurface)) {
    LaunchedEffect(state.copiedRow) {
        if (state.copiedRow == null) return@LaunchedEffect
        delay(COPIED_MILLIS)
        onCopyShown()
    }
    val current = state.vaults.firstOrNull { it.id == state.selectedVaultId }
    TopBar(
        titleBelowActions = LocalDensity.current.fontScale >= 1.3f,
        titleContent = { VaultPicker(state.vaults, current, !state.draftSaving, onSelectVault) },
    ) {
        GlyphButton(R.drawable.ic_nav_security, "Security check", onSecurity, enabled = !state.busy)
        if (onSettings != null) GlyphButton(R.drawable.ic_action_settings, "Settings", onSettings)
        GlyphButton(R.drawable.ic_action_lock, "Lock", onLock)
    }
    state.deviceUnlockOff?.let {
        DeviceUnlockOff(
            reason = it,
            onDismiss = onDismissDeviceUnlockOff,
            modifier = Modifier.padding(horizontal = Space.medium, vertical = Space.tiny),
        )
    }
    SearchAdd(
        query = state.query,
        onSearch = onSearch,
        onAdd = onNewLogin,
        readOnly = state.draftSaving,
        modifier = Modifier.padding(
            start = Space.medium,
            end = Space.medium,
            top = Space.tiny,
            bottom = Space.small,
        ),
    )
    val selectedItem = if (state.draft != null) state.draft.itemId else state.detail?.summary?.itemId
    val selectedVault = if (state.draft != null) state.draft.vaultId else state.detail?.summary?.vaultId
    LazyColumn(modifier = Modifier.fillMaxWidth(), state = listState) {
        val maintenance = state.syncOutcome as? SyncNowOutcome.Maintenance
        val entry = state.maintenanceEntry
        item(key = MAINTENANCE_ITEM) {
            if (maintenance != null && entry != null) {
                val announce = remember(entry) { entry == maintenanceToAnnounce }
                if (announce) {
                    LaunchedEffect(entry) {
                        snapshotFlow { listState.layoutInfo.visibleItemsInfo.any { it.key == MAINTENANCE_ITEM } }
                            .first { it }
                        onMaintenanceShown(entry)
                    }
                }
                Banner(
                    icon = R.drawable.ic_status_warning,
                    title = MAINTENANCE_TITLE,
                    value = MAINTENANCE_DETAIL,
                    message = maintenance.banner,
                    warning = true,
                    announce = announce,
                    modifier = Modifier.padding(horizontal = Space.medium, vertical = Space.tiny),
                )
            } else {
                Spacer(Modifier.height(Space.tiny))
            }
        }
        if (state.items.isEmpty()) {
            item(key = "empty") {
                if (state.busy || state.itemsLoading) {
                    EmptyState("Loading items…")
                } else if (state.query.isNotBlank()) {
                    EmptyState(title = "No items match \"${state.query}\".") {
                        SecondaryButton(value = "Clear search", onClick = { onSearch("") })
                    }
                } else {
                    EmptyState(
                        title = if (current == null) "No items yet" else "This vault is empty",
                        body = "Logins you add on this device are listed here.",
                    ) {
                        PrimaryButton(value = "New login", onClick = onNewLogin)
                    }
                }
            }
        }
        val grouped = state.items.groupBy { recencyOf(it.updatedUnixSeconds, now, zone) }
        for (recency in grouped.keys.sortedBy { it.ordinal }) {
            val members = grouped.getValue(recency)
            if (state.query.isBlank()) {
                item(key = "head-${recency.name}") { GroupHead(recency.heading) }
            }
            items(members, key = { it.vaultId + ":" + it.itemId }) { summary ->
                ItemRow(
                    title = summary.title,
                    subtitle = summary.subtitle,
                    kind = summary.kind,
                    host = summary.host,
                    selected = selectedVault == summary.vaultId && selectedItem == summary.itemId,
                    onClick = { onOpen(summary) },
                    onCopyPassword = if (summary.kind == "login" && state.draft == null) {
                        { onCopyPassword(summary) }
                    } else null,
                    copied = state.copiedRow == summary,
                )
            }
        }
    }
}
