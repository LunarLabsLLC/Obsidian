package gg.scala.obsidian.android.ui.screen

import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.systemBars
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
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.component.Divider
import gg.scala.obsidian.android.ui.component.Glyph
import gg.scala.obsidian.android.ui.component.GlyphButton
import gg.scala.obsidian.android.ui.component.Heading
import gg.scala.obsidian.android.ui.component.Label
import gg.scala.obsidian.android.ui.component.TopBar
import gg.scala.obsidian.android.ui.component.vaultGlyph
import gg.scala.obsidian.android.ui.theme.LocalDarkTheme
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text
import gg.scala.obsidian.ffi.VaultView

private val HEAD_TOP = 6.dp
private val CHOICE_PADDING = 10.dp
private val CHOICE_LINE = 22.sp
private val LEADING = 24.sp
private const val TILE_GLYPH_SCALE = 14f / 24f

@Composable
internal fun VaultPicker(
    vaults: List<VaultView>,
    current: VaultView?,
    enabled: Boolean,
    onSelect: (String?) -> Unit,
    onSecurity: () -> Unit,
    onSettings: () -> Unit,
    onRename: () -> Unit,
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
            .padding(horizontal = Space.tiny),
        horizontalArrangement = Arrangement.spacedBy(Space.small),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Heading(
            value = current?.name ?: "All items",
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
        item {
            Choice("All items", null, selectedId == null, { MenuGlyph(R.drawable.ic_nav_all_items) }) { choose(null) }
        }
        item {
            Heading(
                value = "Vaults",
                modifier = Modifier.padding(start = Space.medium, top = HEAD_TOP, bottom = Space.tiny),
                style = text.fieldLabel,
                color = colors.textSecondary,
            )
        }
        items(vaults, key = { it.id }) { vault ->
            Choice(vault.name, null, selectedId == vault.id, { VaultTile(vault) }) { choose(vault.id) }
        }
        item { Divider(Modifier.padding(vertical = Space.tiny)) }
        for ((label, icon, action) in listOfNotNull(
            Triple("Rename vault", R.drawable.ic_action_edit, onRename).takeIf { current?.organisation == false },
            Triple("Security check", R.drawable.ic_nav_security, onSecurity),
            Triple("Settings", R.drawable.ic_action_settings, onSettings),
        )) {
            item {
                Choice(label, null, null, { MenuGlyph(icon) }) {
                    dismiss()
                    action()
                }
            }
        }
    }
}

@Composable
internal fun ChoiceSheet(title: String, onDismiss: () -> Unit, choices: LazyListScope.() -> Unit) {
    val wide = wideWindow()
    val light = !LocalDarkTheme.current
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        val view = LocalView.current
        val window = (view.parent as? DialogWindowProvider)?.window
        SideEffect {
            window?.run {
                setDimAmount(0f)
                WindowCompat.getInsetsController(this, view).run {
                    isAppearanceLightStatusBars = light
                    isAppearanceLightNavigationBars = light
                }
            }
        }
        val shape = if (wide) {
            RoundedCornerShape(Radius.key)
        } else {
            RoundedCornerShape(topStart = Radius.key, topEnd = Radius.key)
        }
        val bars = WindowInsets.systemBars.asPaddingValues()
        val edge = maxOf(Space.xlarge, bars.calculateTopPadding(), bars.calculateBottomPadding())
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(colors.scrim)
                .pointerInput(onDismiss) { detectTapGestures { onDismiss() } }
                .then(if (wide) Modifier.padding(vertical = edge) else Modifier.statusBarsPadding()),
            contentAlignment = if (wide) Alignment.Center else Alignment.BottomCenter,
        ) {
            Column(
                modifier = Modifier
                    .then(if (wide) Modifier.widthIn(max = Sizes.formPane) else Modifier)
                    .fillMaxWidth()
                    .clip(shape)
                    .background(colors.bgOverlay)
                    .pointerInput(Unit) { detectTapGestures {} }
                    .then(if (wide) Modifier else Modifier.navigationBarsPadding())
                    .padding(vertical = Space.small)
                    .semantics { paneTitle = title },
            ) {
                TopBar(titleContent = { Heading(title, style = text.title) }) {
                    GlyphButton(R.drawable.ic_action_close, "Close", onDismiss, tint = colors.textSecondary)
                }
                LazyColumn(Modifier.selectableGroup(), content = choices)
            }
        }
    }
}

@Composable
internal fun Choice(
    label: String,
    @DrawableRes icon: Int?,
    selected: Boolean?,
    leading: @Composable () -> Unit = {
        if (icon != null) Glyph(icon, null, size = leadingSize(), tint = colors.textSecondary)
    },
    onSelect: () -> Unit,
) = Row(
    modifier = Modifier
        .fillMaxWidth()
        .heightIn(min = Sizes.touchTarget)
        .then(if (selected == true) Modifier.background(colors.bgSelected) else Modifier)
        .then(
            if (selected == null) {
                Modifier.clickable(role = Role.Button, onClick = onSelect)
            } else {
                Modifier.selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
            },
        )
        .padding(horizontal = Space.medium, vertical = CHOICE_PADDING),
    horizontalArrangement = Arrangement.spacedBy(Space.snug),
    verticalAlignment = Alignment.CenterVertically,
) {
    leading()
    Label(
        value = label,
        modifier = Modifier.weight(1f),
        style = (if (selected == true) text.title else text.bodyLarge)
            .copy(lineHeight = CHOICE_LINE, lineHeightStyle = text.navRow.lineHeightStyle),
    )
    if (selected == true) {
        Glyph(R.drawable.ic_action_confirm, null, size = leadingSize() - Space.hair * 2, tint = colors.textLink)
    }
}

@Composable
private fun leadingSize(): Dp = with(LocalDensity.current) { LEADING.toDp() }

@Composable
private fun MenuGlyph(@DrawableRes icon: Int) = Glyph(
    icon,
    null,
    modifier = Modifier.padding(Space.hair),
    size = leadingSize() - Space.hair * 2,
    tint = colors.textSecondary,
)

@Composable
private fun VaultTile(vault: VaultView) {
    val size = leadingSize()
    Box(
        modifier = Modifier.size(size).background(colors.databaseTile, RoundedCornerShape(size / 3)),
        contentAlignment = Alignment.Center,
    ) {
        Glyph(vaultGlyph(vault), null, size = size * TILE_GLYPH_SCALE, tint = colors.databaseTileFg)
    }
}
