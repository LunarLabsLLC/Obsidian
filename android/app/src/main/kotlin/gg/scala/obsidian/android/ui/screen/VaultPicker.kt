package gg.scala.obsidian.android.ui.screen

import android.view.Gravity
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.Tile
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.VaultView

@Composable
internal fun VaultPicker(
    vaults: List<VaultView>,
    current: VaultView?,
    enabled: Boolean,
    onSelect: (String?) -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    val focus = LocalFocusManager.current
    val selectedId = current?.id
    Row(
        modifier = Modifier
            .heightIn(min = Sizes.touchTarget)
            .clip(RoundedCornerShape(Radius.medium))
            .clickable(enabled = enabled, role = Role.Button, onClickLabel = "Change vault") {
                focus.clearFocus()
                open = true
            }
            .padding(start = Space.snug, end = Space.tiny),
        horizontalArrangement = Arrangement.spacedBy(Space.tiny),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (current != null) VaultTile(current)
        Heading(
            value = current?.name ?: "All items",
            modifier = Modifier.weight(1f, fill = false),
            style = text.heading,
            maxLines = 1,
        )
        Glyph(R.drawable.ic_chevron_down, null, tint = colors.textLink)
    }
    if (!open) return
    val dismiss = { open = false }
    val choose: (String?) -> Unit = { id ->
        dismiss()
        if (id != selectedId) onSelect(id)
    }
    val wide = wideWindow()
    Dialog(onDismissRequest = dismiss, properties = DialogProperties(usePlatformDefaultWidth = wide)) {
        val window = (LocalView.current.parent as? DialogWindowProvider)?.window
        SideEffect { window?.setGravity(if (wide) Gravity.CENTER else Gravity.BOTTOM) }
        val shape = if (wide) {
            RoundedCornerShape(Radius.key)
        } else {
            RoundedCornerShape(topStart = Radius.key, topEnd = Radius.key)
        }
        val title = "Show items from"
        Column(
            modifier = Modifier
                .then(if (wide) Modifier.widthIn(max = Sizes.formPane) else Modifier)
                .fillMaxWidth()
                .clip(shape)
                .background(colors.bgOverlay)
                .padding(vertical = Space.small)
                .semantics { paneTitle = title },
        ) {
            TopBar(titleContent = {
                Heading(title, Modifier.padding(start = Space.snug), style = text.title)
            }) {
                GlyphButton(R.drawable.ic_action_close, "Close", dismiss)
            }
            LazyColumn(Modifier.selectableGroup()) {
                item { VaultChoice(null, selectedId == null, choose) }
                items(vaults, key = { it.id }) { vault ->
                    VaultChoice(vault, selectedId == vault.id, choose)
                }
            }
        }
    }
}

@Composable
private fun VaultChoice(vault: VaultView?, selected: Boolean, onSelect: (String?) -> Unit) = Row(
    modifier = Modifier
        .fillMaxWidth()
        .heightIn(min = Sizes.touchTarget)
        .then(if (selected) Modifier.background(colors.bgSelected) else Modifier)
        .selectable(selected = selected, role = Role.RadioButton) { onSelect(vault?.id) }
        .padding(horizontal = Space.medium, vertical = Space.snug),
    horizontalArrangement = Arrangement.spacedBy(Space.snug),
    verticalAlignment = Alignment.CenterVertically,
) {
    if (vault == null) {
        Glyph(R.drawable.ic_nav_all_items, null, size = Sizes.iconLarge, tint = colors.textSecondary)
    } else {
        VaultTile(vault)
    }
    Label(vault?.name ?: "All items", Modifier.weight(1f), style = if (selected) text.title else text.bodyLarge)
    if (selected) Glyph(R.drawable.ic_action_confirm, null, tint = colors.textLink)
}

@Composable
private fun VaultTile(vault: VaultView) {
    val style = text.titleSmall
    val size = with(LocalDensity.current) { style.lineHeight.toDp() } + Space.tiny
    Tile(vault.name, Modifier.clearAndSetSemantics {}, size = size, style = style)
}
