package gg.scala.obsidian.android.ui.component

import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import gg.scala.obsidian.android.CLIPBOARD_NOTE
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.ui.theme.Radius
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.Space
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.android.ui.theme.text

private val ROW_COPY_INSET = 13.dp
private val STATUS_GLYPH = 14.dp
private const val TOAST_WIDTH = 0.9f

@Composable
fun BackButton(value: String, onBack: () -> Unit, modifier: Modifier = Modifier) = Row(
    modifier = modifier
        .heightIn(min = Sizes.touchTarget)
        .clip(RoundedCornerShape(Radius.medium))
        .clickable(onClickLabel = value, role = Role.Button) { onBack() }
        .padding(start = Space.tiny, end = Space.snug),
    horizontalArrangement = Arrangement.spacedBy(Space.tiny),
    verticalAlignment = Alignment.CenterVertically,
) {
    Glyph(R.drawable.ic_chevron_left, null, size = Sizes.icon, tint = colors.textLink)
    Label(value, style = text.back, color = colors.textLink, maxLines = 1)
}

@Composable
fun TopBar(
    title: String = "",
    modifier: Modifier = Modifier,
    back: String? = null,
    onBack: (() -> Unit)? = null,
    titleBelowActions: Boolean = false,
    titleContent: (@Composable () -> Unit)? = null,
    height: Dp = Sizes.bar,
    actions: @Composable () -> Unit = {},
) = Column(modifier.fillMaxWidth().padding(horizontal = Space.medium)) {
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = height),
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
                modifier = Modifier.weight(1f).padding(horizontal = Space.tiny),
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
            modifier = Modifier.padding(horizontal = Space.tiny),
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
    divided: Boolean = false,
    status: (@Composable () -> Unit)? = null,
) {
    val fill = colors.bgSelected
    val line = colors.borderDefault
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.bgSurface)
            .drawBehind {
                if (selected) {
                    val inset = Space.small.toPx()
                    drawRoundRect(
                        color = fill,
                        topLeft = Offset(inset, 0f),
                        size = Size(size.width - 2 * inset, size.height),
                        cornerRadius = CornerRadius(Radius.field.toPx()),
                    )
                }
                if (divided) {
                    val start = (Space.roomy + Sizes.tile + Space.snug).toPx()
                    drawRect(
                        color = line,
                        topLeft = Offset(start, 0f),
                        size = Size(size.width - start - Space.roomy.toPx(), 1.dp.toPx()),
                    )
                }
            }
            .semantics { if (selected) this.selected = true }
            .clickable(enabled = enabled, onClickLabel = "Open", role = Role.Button) { onClick() }
            .padding(
                start = Space.roomy,
                end = if (onCopyPassword == null) Space.roomy else ROW_COPY_INSET,
                top = Space.snug,
                bottom = Space.snug,
            ),
        horizontalArrangement = Arrangement.spacedBy(Space.snug),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ItemTile(title, kind, host)
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Space.hair)) {
            Label(
                value = title,
                style = if (selected) text.rowTitle.copy(fontWeight = FontWeight.Bold) else text.rowTitle,
                maxLines = 2,
            )
            status?.invoke()
            if (subtitle.isNotEmpty()) {
                Label(subtitle, style = text.rowDetail, color = colors.textSecondary, maxLines = 1)
            }
        }
        if (onCopyPassword != null) {
            val account = if (subtitle.isEmpty()) title else "$title, $subtitle"
            GlyphButton(
                icon = if (copied) R.drawable.ic_action_confirm else R.drawable.ic_action_copy,
                description = if (copied) "Copied password for $account" else "Copy password for $account",
                onClick = onCopyPassword,
                modifier = Modifier
                    .size(Sizes.tile)
                    .semantics { if (copied) liveRegion = LiveRegionMode.Polite },
                tint = if (copied) colors.statusSuccessFg else colors.textSecondary,
                enabled = enabled,
                size = Sizes.iconRow,
            )
        }
    }
}

@Composable
fun RowStatus(
    value: String,
    @DrawableRes icon: Int?,
    tint: Color,
    size: Dp = STATUS_GLYPH,
    style: TextStyle = text.bodySmall.copy(
        fontWeight = FontWeight.SemiBold,
        lineHeight = 18.2.sp,
        lineHeightStyle = text.support.lineHeightStyle,
    ),
) = Row(
    horizontalArrangement = Arrangement.spacedBy(Space.tiny),
    verticalAlignment = Alignment.CenterVertically,
) {
    if (icon != null) Glyph(icon, null, size = size, tint = tint)
    Label(value, style = style, color = tint)
}

@Composable
fun FieldRow(
    label: String,
    modifier: Modifier = Modifier,
    height: Dp = Sizes.fieldRow,
    divided: Boolean = true,
    actions: @Composable () -> Unit = {},
    value: @Composable () -> Unit,
) = Box(modifier = modifier.fillMaxWidth()) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = height)
            .padding(vertical = Space.snug),
        horizontalArrangement = Arrangement.spacedBy(Space.small),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier.weight(1f).semantics(mergeDescendants = true) {},
            verticalArrangement = Arrangement.spacedBy(Space.hair),
        ) {
            Label(label, style = text.fieldLabel, color = colors.textSecondary)
            value()
        }
        Row(verticalAlignment = Alignment.CenterVertically, content = { actions() })
    }
    if (divided) Divider(Modifier.align(Alignment.BottomStart))
}

@Composable
fun NavRow(
    @DrawableRes icon: Int,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    divided: Boolean = false,
    selected: Boolean? = null,
    detail: String? = null,
    enabled: Boolean = true,
    opens: Boolean = detail != null,
) = Box {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = Sizes.bar)
            .then(
                if (selected == null) {
                    Modifier.clickable(enabled = enabled, role = Role.Button, onClick = onClick)
                } else {
                    Modifier.selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
                },
            )
            .padding(start = Space.tiny, end = if (detail == null) Space.tiny else Space.none)
            .padding(vertical = if (detail == null) Space.none else Space.snug),
        horizontalArrangement = Arrangement.spacedBy(Space.snug),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Glyph(icon, null, size = Sizes.iconNav, tint = colors.textSecondary)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Space.tiny)) {
            Label(label, style = text.navRow, color = if (enabled) colors.textPrimary else colors.textDisabled)
            if (detail != null) Label(detail, style = text.support, color = colors.textSecondary)
        }
        if (opens) {
            Glyph(R.drawable.ic_chevron_right, null, size = Sizes.iconNav, tint = colors.textSecondary)
        }
        if (selected == true) Glyph(R.drawable.ic_action_confirm, null, tint = colors.textSecondary)
    }
    if (divided) Divider()
}

@Composable
fun Toast(message: String?, modifier: Modifier = Modifier) = BoxWithConstraints(
    modifier = modifier.fillMaxWidth().padding(bottom = Space.medium),
    contentAlignment = Alignment.Center,
) {
    if (message == null) return@BoxWithConstraints
    val copied = message.endsWith(CLIPBOARD_NOTE)
    Row(
        modifier = Modifier
            .widthIn(max = maxWidth * TOAST_WIDTH)
            .clip(RoundedCornerShape(Radius.xlarge))
            .background(colors.textPrimary)
            .padding(horizontal = Space.medium, vertical = Space.snug),
        horizontalArrangement = Arrangement.spacedBy(Space.small),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (copied) Glyph(R.drawable.ic_action_confirm, null, size = Sizes.iconNav, tint = colors.bgSurface)
        Label(
            value = message,
            modifier = Modifier
                .weight(1f, fill = false)
                .semantics { if (!copied) liveRegion = LiveRegionMode.Polite },
            style = text.toast,
            color = colors.bgSurface,
        )
    }
}
