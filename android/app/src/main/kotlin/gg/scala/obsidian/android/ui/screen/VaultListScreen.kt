package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.ui.component.Banner
import gg.scala.obsidian.android.ui.component.EmptyState
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.ItemRow
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.RowStatus
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.SearchAdd
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.component.kindGlyph
import gg.scala.obsidian.android.ui.component.kindName
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SyncNowOutcome
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first

private val SHORT_LIST = 240.dp
private const val MAINTENANCE_ITEM = "server-maintenance"
internal const val MAINTENANCE_TITLE = "Server maintenance"
internal const val MAINTENANCE_DETAIL =
    "You can still receive updates. Changes you make stay on this device until they can sync."

internal val VaultUiState.itemsBackLabel: String
    get() = if (selectedVaultId == null) "All items" else "Items"

@Composable
fun VaultListScreen(
    state: VaultUiState,
    onSelectVault: (String?) -> Unit,
    onSearch: (String) -> Unit,
    onOpen: (ItemSummary) -> Unit,
    onCopyPassword: (ItemSummary) -> Unit,
    onCopyShown: () -> Unit,
    onNewLogin: () -> Unit,
    onSettings: () -> Unit,
    onSecurity: () -> Unit,
    onLock: () -> Unit,
    onDismissDeviceUnlockOff: () -> Unit,
    wide: Boolean,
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
    var alphabetical by rememberSaveable { mutableStateOf(false) }
    var kind by rememberSaveable(state.selectedVaultId) { mutableStateOf<String?>(null) }
    val shown = state.items
        .filter { kind == null || it.kind == kind }
        .let { items -> if (alphabetical) items.sortedBy { it.title.lowercase() } else items }
    val head = @Composable {
        TopBar(
            titleBelowActions = LocalDensity.current.fontScale >= 1.3f,
            titleContent = {
                VaultPicker(
                    vaults = state.vaults,
                    current = current,
                    enabled = !state.draftSaving,
                    onSelect = onSelectVault,
                    onSecurity = onSecurity,
                    onSettings = onSettings,
                )
            },
            height = Sizes.listBar,
        ) {
            GlyphButton(R.drawable.ic_action_lock, "Lock", onLock)
        }
        state.deviceUnlockOff?.let {
            DeviceUnlockOff(
                reason = it,
                onDismiss = onDismissDeviceUnlockOff,
                modifier = Modifier.padding(horizontal = Space.medium, vertical = Space.tiny),
            )
        }
        ListHead(
            kinds = state.items.map { it.kind }.distinct(),
            kind = kind,
            alphabetical = alphabetical,
            onKind = { kind = it },
            onAlphabetical = { alphabetical = it },
            button = if (wide) Modifier.size(Sizes.tile) else Modifier,
        )
    }
    val selectedItem = if (state.draft != null) state.draft.itemId else state.detail?.summary?.itemId
    val selectedVault = if (state.draft != null) state.draft.vaultId else state.detail?.summary?.vaultId
    var touched by remember { mutableStateOf(false) }
    BoxWithConstraints(
        Modifier.weight(1f).pointerInput(Unit) {
            awaitPointerEventScope {
                while (true) touched = awaitPointerEvent(PointerEventPass.Initial).changes.any { it.pressed }
            }
        },
    ) {
        val low = maxHeight < SHORT_LIST * LocalDensity.current.fontScale
        var short by remember { mutableStateOf(low) }
        if (!touched) short = low
        DisposableEffect(short) {
            if (short && listState.firstVisibleItemIndex <= 1 && listState.firstVisibleItemScrollOffset == 0) {
                listState.requestScrollToItem(0)
            }
            onDispose {}
        }
        Column {
            if (!short) head()
            LazyColumn(modifier = Modifier.fillMaxWidth(), state = listState) {
                if (short) item(key = "head") { Column { head() } }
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
                    }
                }
                if (shown.isEmpty()) {
                    item(key = "empty") {
                        if (state.busy || state.itemsLoading) {
                            EmptyState("Loading items…")
                        } else if (kind != null) {
                            EmptyState(title = "No matches") {
                                SecondaryButton(value = "Clear filter", onClick = { kind = null })
                            }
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
                itemsIndexed(shown, key = { _, it -> it.vaultId + ":" + it.itemId }) { index, summary ->
                    ItemRow(
                        title = summary.title,
                        subtitle = summary.subtitle,
                        kind = summary.kind,
                        host = summary.host,
                        selected = selectedVault == summary.vaultId && selectedItem == summary.itemId,
                        onClick = { onOpen(summary) },
                        onCopyPassword = if (summary.kind == "login") {
                            { onCopyPassword(summary) }
                        } else null,
                        copied = state.copiedRow == summary,
                        divided = index > 0,
                        status = state.findings[summary.vaultId to summary.itemId]?.let {
                            {
                                if (it == SecurityCheck.BREACHED) {
                                    RowStatus("Breached", R.drawable.ic_status_danger, colors.statusDangerFg)
                                } else {
                                    RowStatus("Reused", R.drawable.ic_status_warning, colors.statusWarningFg)
                                }
                            }
                        },
                    )
                }
                item(key = "end") { Spacer(Modifier.height(Space.large)) }
            }
        }
    }
    ActionBar(Modifier.fillMaxWidth()) {
        SearchAdd(
            query = state.query,
            onSearch = onSearch,
            onAdd = onNewLogin,
            placeholder = if (LocalDensity.current.fontScale >= 1.3f) {
                "Search"
            } else {
                "Search ${current?.name ?: "all items"}"
            },
            readOnly = state.draftSaving,
        )
    }
}

@Composable
private fun ListHead(
    kinds: List<String>,
    kind: String?,
    alphabetical: Boolean,
    onKind: (String?) -> Unit,
    onAlphabetical: (Boolean) -> Unit,
    button: Modifier,
) {
    var sorting by remember { mutableStateOf(false) }
    var filtering by remember { mutableStateOf(false) }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = Space.roomy, end = Space.medium, bottom = Space.snug),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Heading(
            value = kind?.let(::kindName) ?: if (alphabetical) "Alphabetical" else "Recent",
            modifier = Modifier.weight(1f),
            style = text.group,
            color = colors.textSecondary,
        )
        GlyphButton(R.drawable.ic_action_sort, "Sort items", { sorting = true }, button)
        GlyphButton(R.drawable.ic_action_filter, "Filter", { filtering = true }, button)
    }
    if (sorting) {
        ChoiceSheet("Sort items", { sorting = false }) {
            for ((label, value) in listOf("Recent" to false, "Alphabetical" to true)) {
                item {
                    Choice(label, R.drawable.ic_action_sort, alphabetical == value) {
                        sorting = false
                        onAlphabetical(value)
                    }
                }
            }
        }
    }
    if (filtering) {
        ChoiceSheet("Filter", { filtering = false }) {
            for (option in listOf(null) + kinds) {
                item {
                    Choice(
                        label = option?.let(::kindName) ?: "All",
                        icon = option?.let(::kindGlyph) ?: R.drawable.ic_action_filter,
                        selected = kind == option,
                    ) {
                        filtering = false
                        onKind(option)
                    }
                }
            }
        }
    }
}
