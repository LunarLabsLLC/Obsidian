package gg.scala.obsidian.android.ui.component

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun BottomNavigation(
    route: Route,
    onItems: () -> Unit,
    onGenerator: () -> Unit,
    onSettings: () -> Unit,
) = Column(Modifier.fillMaxWidth().background(colors.bgSurface)) {
    Divider()
    Row(Modifier.selectableGroup().fillMaxWidth().height(IntrinsicSize.Min)) {
        val tab = Modifier.weight(1f).fillMaxHeight()
        Destination("Items", R.drawable.ic_nav_all_items, route == Route.LIST, onItems, tab)
        Destination("Generator", R.drawable.ic_action_generate, route == Route.GENERATOR, onGenerator, tab)
        Destination("Settings", R.drawable.ic_action_settings, route == Route.SETTINGS, onSettings, tab)
    }
}

@Composable
private fun Destination(
    label: String,
    icon: Int,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier,
) = Column(
    modifier = modifier
        .heightIn(min = 56.dp)
        .selectable(selected = selected, role = Role.Tab, onClick = onClick)
        .padding(vertical = Space.tiny),
    verticalArrangement = Arrangement.spacedBy(Space.tiny, Alignment.CenterVertically),
    horizontalAlignment = Alignment.CenterHorizontally,
) {
    val tint = if (selected) colors.textLink else colors.textSecondary
    Glyph(icon, null, size = 24.dp, tint = tint)
    Label(
        value = label,
        style = text.label.copy(
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
        ),
        align = TextAlign.Center,
        color = tint,
    )
}
