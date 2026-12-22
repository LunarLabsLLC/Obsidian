package gg.scala.obsidian.android.ui.screen

import androidx.annotation.DrawableRes
import android.view.Gravity
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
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
import gg.scala.obsidian.android.ui.component.LoginTile
import gg.scala.obsidian.android.ui.component.NavRow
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
    onSecurity: (() -> Unit)? = null,
    onSettings: (() -> Unit)? = null,
) {
    val name = current?.name ?: "All items"
    if (vaults.size < 2 && onSecurity == null && onSettings == null) {
        Heading(name, Modifier.padding(start = Space.tiny), style = text.scope, maxLines = 1)
        return
    }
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
            .padding(horizontal = Space.tiny),
        horizontalArrangement = Arrangement.spacedBy(Space.small),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Heading(
            value = name,
            modifier = Modifier.weight(1f, fill = false),
            style = text.scope,
            maxLines = 1,
        )
        Glyph(R.drawable.ic_chevron_down, null)
    }
    if (!open) return
    val dismiss = { open = false }
    val choose: (String?) -> Unit = { id ->
        dismiss()
        if (id != selectedId) onSelect(id)
    }
    ChoiceSheet("Show items from", dismiss) {
        item { Choice("All items", R.drawable.ic_nav_all_items, selectedId == null) { choose(null) } }
        items(vaults, key = { it.id }) { vault ->
            Choice(vault.name, null, selectedId == vault.id, { VaultTile(vault) }) { choose(vault.id) }
        }
        for ((label, icon, action) in listOf(
            Triple("Security check", R.drawable.ic_nav_security, onSecurity),
            Triple("Settings", R.drawable.ic_action_settings, onSettings),
        )) {
            if (action != null) {
                item {
                    Box(Modifier.padding(horizontal = Space.snug)) {
                        NavRow(icon, label, onClick = {
                            dismiss()
                            action()
                        })
                    }
                }
            }
        }
    }
}

@Composable
internal fun ChoiceSheet(title: String, onDismiss: () -> Unit, choices: LazyListScope.() -> Unit) {
    val wide = wideWindow()
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = wide)) {
        val window = (LocalView.current.parent as? DialogWindowProvider)?.window
        SideEffect { window?.setGravity(if (wide) Gravity.CENTER else Gravity.BOTTOM) }
        val shape = if (wide) {
            RoundedCornerShape(Radius.key)
        } else {
            RoundedCornerShape(topStart = Radius.key, topEnd = Radius.key)
        }
        Column(
            modifier = Modifier
                .then(if (wide) Modifier.widthIn(max = Sizes.formPane) else Modifier)
                .fillMaxWidth()
                .clip(shape)
                .background(colors.bgOverlay)
                .padding(vertical = Space.small)
                .semantics { paneTitle = title },
        ) {
            TopBar(titleContent = { Heading(title, style = text.title) }) {
                GlyphButton(R.drawable.ic_action_close, "Close", onDismiss)
            }
            LazyColumn(Modifier.selectableGroup(), content = choices)
        }
    }
}

@Composable
internal fun Choice(
    label: String,
    @DrawableRes icon: Int?,
    selected: Boolean,
    leading: @Composable () -> Unit = {
        if (icon != null) Glyph(icon, null, size = Sizes.iconLarge, tint = colors.textSecondary)
    },
    onSelect: () -> Unit,
) = Row(
    modifier = Modifier
        .fillMaxWidth()
        .heightIn(min = Sizes.touchTarget)
        .then(if (selected) Modifier.background(colors.bgSelected) else Modifier)
        .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
        .padding(horizontal = Space.medium, vertical = Space.snug),
    horizontalArrangement = Arrangement.spacedBy(Space.snug),
    verticalAlignment = Alignment.CenterVertically,
) {
    leading()
    Label(label, Modifier.weight(1f), style = if (selected) text.title else text.bodyLarge)
    if (selected) Glyph(R.drawable.ic_action_confirm, null, tint = colors.textLink)
}

@Composable
private fun VaultTile(vault: VaultView) {
    val size = with(LocalDensity.current) { text.titleSmall.lineHeight.toDp() } + Space.tiny
    LoginTile(vault.name, vault.id, size = size)
}
