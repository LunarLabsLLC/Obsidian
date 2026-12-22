package gg.scala.obsidian.android.ui.component

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

@Composable
fun BackButton(value: String, onBack: () -> Unit, modifier: Modifier = Modifier) = Row(
    modifier = modifier
        .heightIn(min = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .clickable(onClickLabel = value, role = Role.Button) { onBack() }
        .padding(start = Space.tiny, end = Space.snug),
    horizontalArrangement = Arrangement.spacedBy(Space.hair),
    verticalAlignment = Alignment.CenterVertically,
) {
    Glyph(R.drawable.ic_chevron_left, null, size = Sizes.icon, tint = colors.textLink)
    Label(value, style = text.quietAction, color = colors.textLink, maxLines = 1)
}

@Composable
fun TopBar(
    title: String = "",
    modifier: Modifier = Modifier,
    back: String? = null,
    onBack: (() -> Unit)? = null,
    titleBelowActions: Boolean = false,
    titleContent: (@Composable () -> Unit)? = null,
    actions: @Composable () -> Unit = {},
) = Column(modifier.fillMaxWidth().padding(horizontal = Space.tiny)) {
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = Sizes.bar),
        horizontalArrangement = Arrangement.spacedBy(Space.tiny),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (back != null && onBack != null) BackButton(back, onBack)
        if (titleBelowActions || (title.isEmpty() && titleContent == null)) {
            Spacer(modifier = Modifier.weight(1f))
        } else if (titleContent != null) {
            Box(Modifier.weight(1f)) { titleContent() }
        } else {
            Heading(
                value = title,
                modifier = Modifier.weight(1f).padding(horizontal = Space.snug),
                style = text.heading,
                maxLines = 1,
            )
        }
        actions()
    }
    if (titleBelowActions && titleContent != null) {
        titleContent()
    } else if (titleBelowActions && title.isNotEmpty()) {
        Heading(
            value = title,
            modifier = Modifier.padding(horizontal = Space.snug),
            style = text.heading,
        )
    }
}

@Composable
fun ItemRow(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    kind: String = "login",
    host: String? = null,
    onCopyPassword: (() -> Unit)? = null,
    copied: Boolean = false,
    status: (@Composable () -> Unit)? = null,
) {
    val marker = colors.borderSelected
    val fill = colors.bgSelected
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = Sizes.row)
            .background(colors.bgSurface)
            .drawBehind {
                if (!selected) return@drawBehind
                val inset = Space.small.toPx()
                val bar = Size(Space.tiny.toPx(), Space.large.toPx())
                drawRoundRect(
                    color = fill,
                    topLeft = Offset(inset, 0f),
                    size = Size(size.width - 2 * inset, size.height),
                    cornerRadius = CornerRadius(Radius.xlarge.toPx()),
                )
                drawRoundRect(
                    color = marker,
                    topLeft = Offset(0f, (size.height - bar.height) / 2),
                    size = bar,
                    cornerRadius = CornerRadius(bar.width / 2),
                )
            }
            .semantics { if (selected) this.selected = true }
            .clickable(enabled = enabled, onClickLabel = "Open", role = Role.Button) { onClick() }
            .padding(
                start = Space.medium,
                end = if (onCopyPassword == null) Space.medium else Space.tiny,
                top = Space.small,
                bottom = Space.small,
            ),
        horizontalArrangement = Arrangement.spacedBy(Space.snug),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (kind == "login") LoginTile(title, host) else Tile(title)
        Column(modifier = Modifier.weight(1f)) {
            Label(
                value = title,
                style = text.body.copy(
                    fontWeight = androidx.compose.ui.text.font.FontWeight.Medium,
                ),
                maxLines = 1,
            )
            status?.invoke()
            if (subtitle.isNotEmpty()) {
                Label(subtitle, style = text.label, color = colors.textSecondary, maxLines = 1)
            }
        }
        if (onCopyPassword != null) {
            val account = if (subtitle.isEmpty()) title else "$title, $subtitle"
            GlyphButton(
                icon = if (copied) R.drawable.ic_action_confirm else R.drawable.ic_action_copy,
                description = if (copied) "Copied password for $account" else "Copy password for $account",
                onClick = onCopyPassword,
                modifier = if (copied) Modifier.semantics { liveRegion = LiveRegionMode.Polite } else Modifier,
                tint = if (copied) colors.statusSuccessFg else colors.textSecondary,
                enabled = enabled,
            )
        }
    }
}

@Composable
fun FieldRow(
    label: String,
    modifier: Modifier = Modifier,
    height: Dp = Sizes.fieldRow,
    actions: @Composable () -> Unit = {},
    value: @Composable () -> Unit,
) = Column(modifier = modifier.fillMaxWidth()) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = height)
            .padding(vertical = Space.small),
        horizontalArrangement = Arrangement.spacedBy(Space.snug),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier.weight(1f).semantics(mergeDescendants = true) {},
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
        contentAlignment = Alignment.Center,
    ) {
        Label(
            value = message,
            modifier = Modifier
                .widthIn(max = Sizes.keyPane)
                .fillMaxWidth()
                .clip(RoundedCornerShape(Radius.medium))
                .background(colors.bgOverlay)
                .border(1.dp, colors.borderStrong, RoundedCornerShape(Radius.medium))
                .padding(horizontal = Space.snug, vertical = Space.small)
                .semantics { liveRegion = LiveRegionMode.Polite },
            style = text.bodySmall,
            color = colors.textPrimary,
        )
    }
}
