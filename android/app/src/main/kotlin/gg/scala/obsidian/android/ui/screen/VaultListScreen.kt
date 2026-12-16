package gg.scala.obsidian.android.ui.screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.VaultUiState
import gg.scala.obsidian.android.recencyOf
import gg.scala.obsidian.android.ui.component.EmptyState
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.GroupHead
import gg.scala.obsidian.android.ui.component.ItemRow
import gg.scala.obsidian.android.ui.component.PrimaryButton
import gg.scala.obsidian.android.ui.component.SecondaryButton
import gg.scala.obsidian.android.ui.component.TextInput
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.ffi.ItemSummary
import java.time.Instant
import java.time.ZoneId

@Composable
fun VaultListScreen(
    state: VaultUiState,
    now: Instant,
    zone: ZoneId,
    onSearch: (String) -> Unit,
    onOpen: (ItemSummary) -> Unit,
    onNewLogin: () -> Unit,
    onSettings: (() -> Unit)?,
    onSecurity: () -> Unit,
    onLock: () -> Unit,
    onDismissDeviceUnlockOff: () -> Unit,
    modifier: Modifier = Modifier,
    listState: LazyListState = rememberLazyListState(),
) = Column(modifier = modifier.fillMaxSize().background(colors.bgSurface)) {
    TopBar(title = "All items") {
        GlyphButton(R.drawable.ic_action_add, "New login", onNewLogin)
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
    TextInput(
        value = state.query,
        onValue = onSearch,
        modifier = Modifier.padding(
            start = Space.medium,
            end = Space.medium,
            top = Space.tiny,
            bottom = Space.small,
        ),
        label = "Search",
        readOnly = state.draftSaving,
        placeholder = "Search",
        imeAction = ImeAction.Search,
        leading = { Glyph(R.drawable.ic_action_search, null, tint = colors.textTertiary) },
    )
    val selectedItem = if (state.draft != null) state.draft.itemId else state.detail?.summary?.itemId
    if (state.items.isEmpty()) {
        if (state.query.isNotBlank()) {
            EmptyState(title = "No items match \"${state.query}\".") {
                SecondaryButton(value = "Clear search", onClick = { onSearch("") })
            }
        } else {
            EmptyState(
                title = "This vault is empty",
                body = "Logins you add on this device are listed here.",
            ) {
                PrimaryButton(value = "New login", onClick = onNewLogin)
            }
        }
        return@Column
    }
    LazyColumn(modifier = Modifier.fillMaxWidth(), state = listState) {
        val grouped = state.items.groupBy { recencyOf(it.updatedUnixSeconds, now, zone) }
        for (recency in grouped.keys.sortedBy { it.ordinal }) {
            val members = grouped.getValue(recency)
            if (state.query.isBlank()) {
                item(key = "head-${recency.name}") { GroupHead(recency.heading) }
            }
            items(members, key = { it.itemId }) { summary ->
                ItemRow(
                    title = summary.title,
                    subtitle = summary.subtitle,
                    selected = selectedItem == summary.itemId,
                    onClick = { onOpen(summary) },
                )
            }
        }
    }
}
