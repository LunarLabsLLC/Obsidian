package gg.scala.obsidian.android.ui.component

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun TopBar(
    title: String,
    modifier: Modifier = Modifier,
    back: String? = null,
    onBack: (() -> Unit)? = null,
    actions: @Composable () -> Unit = {},
) = Row(
    modifier = modifier
        .fillMaxWidth()
        .heightIn(min = Sizes.bar)
        .padding(horizontal = Space.tiny),
    horizontalArrangement = Arrangement.spacedBy(Space.tiny),
    verticalAlignment = Alignment.CenterVertically,
) {
    if (back != null && onBack != null) {
        Row(
            modifier = Modifier
                .weight(1f)
                .heightIn(min = Sizes.touchTarget)
                .clip(RoundedCornerShape(Radius.medium))
                .clickable(onClickLabel = back, role = Role.Button) { onBack() }
                .padding(start = Space.tiny, end = Space.snug),
            horizontalArrangement = Arrangement.spacedBy(Space.hair),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Glyph(R.drawable.ic_chevron_left, null, size = Sizes.iconLarge)
            Label(back, style = text.bodyLarge, maxLines = 1)
        }
    } else {
        Label(
            value = title,
            modifier = Modifier
                .weight(1f)
                .padding(horizontal = Space.snug)
                .semantics { heading() },
            style = text.heading,
            maxLines = 1,
        )
    }
    actions()
}

@Composable
fun ItemRow(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) = Row(
    modifier = modifier
        .fillMaxWidth()
        .heightIn(min = Sizes.row)
        .background(if (selected) colors.bgSelected else colors.bgSurface)
        .clickable(onClickLabel = title, role = Role.Button) { onClick() }
        .padding(horizontal = Space.medium, vertical = Space.small),
    horizontalArrangement = Arrangement.spacedBy(Space.snug),
    verticalAlignment = Alignment.CenterVertically,
) {
    Tile(title)
    Column(modifier = Modifier.weight(1f)) {
        Label(
            value = title,
            style = text.body.copy(
                fontWeight = androidx.compose.ui.text.font.FontWeight.Medium,
            ),
            maxLines = 1,
        )
        if (subtitle.isNotEmpty()) {
            Label(subtitle, style = text.label, color = colors.textSecondary, maxLines = 1)
        }
    }
}

@Composable
fun FieldRow(
    label: String,
    modifier: Modifier = Modifier,
    actions: @Composable () -> Unit = {},
    value: @Composable () -> Unit,
) = Column(modifier = modifier.fillMaxWidth()) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = Sizes.fieldRow)
            .padding(vertical = Space.small),
        horizontalArrangement = Arrangement.spacedBy(Space.snug),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(Space.hair),
        ) {
            Label(label, style = text.label, color = colors.textSecondary)
            value()
        }
        Row(
            horizontalArrangement = Arrangement.spacedBy(Space.tiny),
            verticalAlignment = Alignment.CenterVertically,
            content = { actions() },
        )
    }
    Divider()
}

@Composable
fun Toast(message: String?, modifier: Modifier = Modifier) {
    if (message == null) return
    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = Space.medium, vertical = Space.small),
    ) {
        Label(
            value = message,
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(Radius.medium))
                .background(colors.statusNeutralBg)
                .padding(horizontal = Space.snug, vertical = Space.small),
            style = text.bodySmall,
            color = colors.statusNeutralFg,
        )
    }
}
